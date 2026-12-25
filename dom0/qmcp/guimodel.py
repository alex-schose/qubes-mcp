"""qmcp.guimodel — what the operator's window decides, without GTK.

The window (`qmcp.gui`, started as `qmcp-gui`) is a front end over the `qmcp`
command, never a second implementation of it:

- it reads by running `qmcp ...` (JSON wherever the command offers it) as
  qmcp-mgmt's one user, and changes things only by running `qmcp ...` too,
  the command a person would type, which it then shows. It never imports
  qubesadmin and never runs as root, so it can do
  nothing the command cannot, and every change it makes has a command the
  operator can read and replay;
- every string it displays passes through `esc()`, which shows text the way
  the command's JSON does. The audit log keeps text the hub or a lead chose
  (the names, keys and options of every call to a state-changing service,
  never a value being set, up to 128 characters each and logged before they
  are checked), so a newline, a bidi override or markup in it must reach the
  screen as visible escapes, never as layout. A proposal's title is the hub's
  own words too: escaped like everything else, and labelled as written by AI
  wherever it is shown;
- roles come from the project records and the badges, never from a qube's
  label colour, which the hub may set;
- a proposal is accepted with the fingerprint of the `proposal show` on
  display, so the command refuses a stored file that changed after the
  operator read it;
- the networks the forms offer are the enrolled gateways (`gateway list`:
  a qube qmcp-mgmt sees wearing `qmcp-use` that provides network, which the
  operator tags in dom0), and a lead's firewall is shown from its own read (`project firewall NAME
  --json`): rules that could not be read are never shown as an empty list;
- a lead's model is a remote endpoint or a self-hosted model qube. The forms
  offer as a model qube only the qubes the command would take, as their `list`
  rows show it; choosing one takes the lead's network to none, which the form
  says in red before OK when the lead has one, and a qube that already serves
  another project carries the command's own warning that sharing it is a path
  between them;
- a qube that came back from a backup, or was copied by hand, wears
  `qmcp-quarantine` once the restore check holds it, and the rulebook refuses
  every call into it and out of it: it is placed under Needs attention from
  that badge, with its row of `restored list --json` beside it, until the
  operator accepts or rejects it. One whose label does not match and that is
  not held yet is placed there from that row, since `qmcp check` fails on it;
- the operator files change through `settings set`, from the Settings tab;
- a form refuses only what it cannot build into a command (a field missing
  or malformed) and a read that changed since it opened (the `*_changed`
  checks); everything the command checks, it checks when OK runs it, and its
  refusal is the report's.

It cannot go stale: `tests/test_gui.py` walks the command's parser and the
JSON each read returns, and fails on any command, option or field the window
neither offers nor exempts here by name, with a reason.
"""
from __future__ import annotations

import json
import os
import shlex

from qmcp import audit, birth, core, firewall, fleet, names, projects, proposals

QMCP = "/usr/bin/qmcp"
#: Audit lines the viewer reads.
AUDIT_TAIL = 200


# ======================================================================= text

class Shown(str):
    """Text that has been through `esc()` or `esc_lines()`: the only kind the
    window's widgets accept. Joining or formatting gives a plain `str` again,
    which they refuse, so composed text must be built raw and escaped once.
    Only `esc()`, `esc_lines()`, `esc_items()` and `audit_detail()` (the last
    two join `esc()` output) make one; a test holds the module to that."""
    __slots__ = ()


def esc(value) -> Shown:
    """Text for a widget, shown as the command's JSON shows it.

    A string comes out printable ASCII: every control, format and non-ASCII
    character, DEL included, becomes a visible escape (`\\n`, `\\u202e`), as
    `json.dumps` with `ensure_ascii` writes it. Lists and dicts are shown as
    compact JSON. Names Qubes accepts are ASCII already, so they look
    unchanged."""
    if value is None:
        return Shown("-")
    if isinstance(value, bool):
        return Shown("yes" if value else "no")
    if isinstance(value, int):
        return Shown(str(value))
    if isinstance(value, str):
        text = json.dumps(value, ensure_ascii=True)[1:-1]
    else:
        try:
            text = json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(", ", ": "))
        except (TypeError, ValueError):
            text = json.dumps(repr(value), ensure_ascii=True)[1:-1]
    return Shown(text)


def esc_lines(text) -> Shown:
    """The command's own multi-line output (a report, an error): each line
    escaped, the line breaks kept, so a report still reads as one."""
    return Shown("\n".join(esc(line) for line in str(text).splitlines()))


def esc_items(values) -> Shown:
    """Each value on a line of its own, escaped as `esc()` escapes it, for a
    list read line by line (firewall rules). `esc()` leaves no line break in a
    value, so whatever one holds it is one line: never two, never joined to
    the next."""
    return Shown("\n".join(esc(value) for value in values))


def size(n) -> Shown:
    if n is None:
        return esc(None)
    if not isinstance(n, int) or isinstance(n, bool):
        return esc(n)
    return esc(f"{n / 1024 ** 3:.1f} GiB")


def quota_text(n) -> str:
    """A quota as the command accepts it back: whole GiB as `20G`, else bytes."""
    if not isinstance(n, int) or isinstance(n, bool):
        return ""
    return f"{n // 1024 ** 3}G" if n % 1024 ** 3 == 0 else str(n)


# ======================================================================= commands

def read_cmd(*args) -> list:
    return [QMCP, *args]


def write_cmd(*args) -> list:
    """A command that changes something; it runs as the same user as a read."""
    return [QMCP, *args]


def shown(argv) -> Shown:
    """The command as the window shows it: exactly what ran, quoted for a shell."""
    return esc(shlex.join(argv))


#: Everything a refresh runs, as qmcp-mgmt's user.
READS = {
    # The restore check acts on what it finds (the hold), so it runs first and
    # alone (`FIRST_READS`): the reads after it show what it held.
    "gate": read_cmd("gate", "--json"),
    "fleet": read_cmd("list", "--all", "--json"),
    "projects": read_cmd("project", "list", "--json"),
    "check": read_cmd("check", "--json"),
    "settings": read_cmd("settings", "--json"),
    "audit": read_cmd("audit", "tail", str(AUDIT_TAIL)),
    "audit_status": read_cmd("audit", "status", "--json"),
    "proposals": read_cmd("proposal", "list", "--json"),
    "gateways": read_cmd("gateway", "list", "--json"),
    # After the restore check, which holds what came back from a backup first.
    "restored": read_cmd("restored", "list", "--json"),
}
#: The reads a refresh runs before the others start.
FIRST_READS = ("gate",)
#: The reads that act as well (the restore check's holds; `check` holds what
#: the restore check finds too): the window stops waiting for one at its
#: timeout but never kills it, so a hold is never cut off half-way.
ACTING_READS = frozenset({"gate", "check"})


def audit_tail(caller=None) -> list:
    """The Audit tab's read: the install's last `AUDIT_TAIL` lines, or with
    `caller` the last `AUDIT_TAIL` of that caller's, so a busy hub never
    pushes the operator's or the gate's lines off the tab."""
    argv = read_cmd("audit", "tail", str(AUDIT_TAIL))
    return argv + ["--caller", caller] if caller else argv


def audit_callers(settings, project_rows) -> list:
    """The callers the Audit tab offers: qmcp's own and the principals."""
    out = ["operator", "gate", "rotate"]
    hub = (settings or {}).get("hub") if isinstance(settings, dict) else None
    if isinstance(hub, str) and hub and hub not in out:
        out.append(hub)
    for r in project_rows or ():
        lead = r.get("lead") if isinstance(r, dict) else None
        if isinstance(lead, str) and lead and lead not in out:
            out.append(lead)
    return out


class Result:
    """One finished command."""

    __slots__ = ("argv", "rc", "out", "err")

    def __init__(self, argv, rc: int, out: str = "", err: str = "") -> None:
        self.argv, self.rc, self.out, self.err = list(argv), rc, out, err

    @property
    def ok(self) -> bool:
        return self.rc == 0

    def __repr__(self):
        return f"<Result rc={self.rc} {self.argv[-3:]}>"


class FormError(ValueError):
    """A form the command would refuse anyway, caught before anything runs."""


def _qube(name, what: str) -> str:
    if not projects.valid_qube_name(name):
        raise FormError(f"{what}: choose a qube")
    return name


def _network(name, what: str) -> str:
    return "none" if name in (None, "none") else _qube(name, what)


def _key(key) -> str:
    """A project as the command names it: its label, or its slot."""
    if not isinstance(key, str) or not (projects.LABEL_RE.match(key) or key in projects.SLOTS):
        raise FormError("choose a project")
    return key


#: Why a standalone lead comes only from a template, in the command's words.
STANDALONE_FROM_TEMPLATE = ("a cloned or promoted lead keeps the class of the qube it comes "
                            "from: a standalone lead is made from a template")


def _lead(source, origin, lead_name, lead_netvm, lead_class="appvm",
          allow_existing=False) -> list:
    """`allow_existing`: a new project may re-enter a lead that already wears
    its slot's badges (`--lead-existing`); a lead change never does."""
    if source not in ("template", "clone", "promote") + (("existing",) if allow_existing else ()):
        raise FormError("say where the lead comes from")
    if lead_class not in fleet.LEAD_CLASSES:
        raise FormError("the lead is an AppVM or a standalone")
    out = [f"--lead-{source}", _qube(origin, "the lead's source")]
    if lead_class != "appvm":
        if source != "template":
            raise FormError(STANDALONE_FROM_TEMPLATE)
        out += ["--lead-class", lead_class]
    if lead_name:
        if source in ("promote", "existing"):
            raise FormError("a promoted or re-entered lead keeps its own name")
        out += ["--lead-name", _qube(lead_name, "the lead's name")]
    if lead_netvm is not None:
        out += ["--lead-netvm", _network(lead_netvm, "the lead's network")]
    return out


def _model(text) -> str:
    """A model endpoint, `host:port`, checked with the command's own check
    (`firewall.model_text`) and sent as typed: the command keeps its
    canonical form."""
    text = (text or "").strip()
    if not text:
        raise FormError("give the model endpoint, host:port, e.g. api.anthropic.com:443")
    try:
        firewall.model_text(text)
    except firewall.FirewallError as e:
        raise FormError(str(e)) from None
    return text


def _model_qube(name, allow_none=False) -> str:
    """A self-hosted model qube as the command takes it: a qube's name, or
    `none` where taking the project's away is meant (a lead change, a lead's
    firewall). A new project has none to take away."""
    if name == "none":
        if allow_none:
            return name
        raise FormError("choose the model qube")
    return _qube(name, "the model qube")


def _model_options(model, model_qube, lead_netvm, allow_none=False) -> list:
    """`--model HOST:PORT` or `--model-qube QUBE`, never both, refused where
    the command refuses them (`fleet._model_qube_lead_netvm`), in its words: a
    lead whose model is a qube has no network."""
    typed = (model or "").strip()
    if model_qube is None:
        return ["--model", _model(typed)] if typed else []
    if typed:
        raise FormError("say --model HOST:PORT or --model-qube QUBE, not both")
    if lead_netvm not in (None, "none"):
        raise FormError("a lead whose model is a qube has no network: drop --lead-netvm "
                        "(or give --lead-netvm none)")
    return ["--model-qube", _model_qube(model_qube, allow_none)]


def _quota(text) -> str:
    """Checked with the command's own check (`fleet._quota`, which create and
    edit run on the text they are given), so the window never accepts a size
    the command refuses, or refuses one it accepts."""
    text = (text or "").strip()
    if not text:
        raise FormError("give the workers' disk quota, e.g. 20G")
    try:
        fleet._quota(text)
    except fleet.ProjectError as e:
        raise FormError(str(e)) from None
    except Exception:
        raise FormError("the quota is a size such as 20G") from None
    return text


def lead_name_from(typed, space):
    """A lead's full name from what the operator typed after the project's
    space (`ai-<label>-`), shown fixed in front of the field: the space goes in
    front unless it was typed already. None when nothing was typed: the command
    then names the lead `<space>lead`. Judged with the command's own rule."""
    typed = (typed or "").strip()
    if not typed:
        return None
    name = typed if typed.startswith(space) else space + typed
    why = birth.name_refusal(name, space)
    if why:
        raise FormError(f"lead name {name}: {why}")
    return name


def create_project(label, lead_source, lead_origin, lead_name=None, lead_netvm=None,
                   templates=(), networks=(), quota=None, dump=False, model=None,
                   model_qube=None, lead_class="appvm") -> list:
    """`model` is the lead's model endpoint, or None; whether the lead needs
    one is the command's to judge. `model_qube` is a self-hosted model qube
    instead; then the lead has no network."""
    if not isinstance(label, str) or not label:
        raise FormError("give a label")
    if not networks:
        raise FormError("tick at least one worker network (a gateway, or none)")
    lead = _lead(lead_source, lead_origin, lead_name, lead_netvm, lead_class,
                 allow_existing=True)
    argv = write_cmd("project", "create", label)
    argv += lead
    argv += _model_options(model, model_qube, lead_netvm)
    for t in templates:
        argv += ["--template", _qube(t, "an approved template")]
    for n in networks:
        argv += ["--network", _network(n, "a worker network")]
    argv += ["--quota", _quota(quota)]
    if dump:
        argv.append("--dump")
    return argv


def edit_project(key, templates=None, networks=None, quota=None) -> list:
    """Only what changed: None leaves a part as it is."""
    argv = write_cmd("project", "edit", _key(key))
    if templates is None and networks is None and quota is None:
        raise FormError("nothing changed")
    if templates is not None:
        if not templates:
            raise FormError("a project needs at least one approved template")
        for t in templates:
            argv += ["--template", _qube(t, "an approved template")]
    if networks is not None:
        if not networks:
            raise FormError("a project needs at least one worker network")
        for n in networks:
            argv += ["--network", _network(n, "a worker network")]
    if quota is not None:
        argv += ["--quota", _quota(quota)]
    return argv


def remove_lead(key) -> list:
    return write_cmd("project", "lead", _key(key), "--remove")


def change_lead(key, lead_source, lead_origin, lead_name=None, lead_netvm=None,
                keep_old=False, model=None, add_old_network=False, model_qube=None,
                lead_class="appvm") -> list:
    """`model` None: a new lead with a network takes the project's model, and
    one without keeps the project's model qube. `model_qube` names another
    model qube, or `none` takes the project's away; either way the new lead
    has no network. `add_old_network` goes with `keep_old` only, as the
    command has it."""
    argv = write_cmd("project", "lead", _key(key),
                     *_lead(lead_source, lead_origin, lead_name, lead_netvm, lead_class))
    if add_old_network and not keep_old:
        raise FormError("the old lead's network can be added only when it is kept as a worker")
    if keep_old:
        argv.append("--keep-old")
    if add_old_network:
        argv.append("--add-old-network")
    return argv + _model_options(model, model_qube, lead_netvm, allow_none=True)


def add_dump(key, sink_name=None) -> list:
    argv = write_cmd("project", "dump", _key(key))
    if sink_name:
        argv += ["--name", _qube(sink_name, "the sink's name")]
    return argv


def move(qube, target, confirm=False, proxy=False) -> list:
    if target != "none":
        _key(target)
    argv = write_cmd("project", "move", _qube(qube, "the qube to move"), target)
    if confirm:
        argv.append("--yes")
    if proxy:
        argv.append("--proxy")
    return argv


def delete_plan(key, sink_removed=False) -> list:
    """Without --yes the command prints what it would remove and changes
    nothing, so it runs as a read."""
    return read_cmd("project", "delete", _key(key), *(["--sink-removed"] if sink_removed else []))


def delete_project(key, sink_removed=False) -> list:
    return write_cmd("project", "delete", _key(key), "--yes",
                     *(["--sink-removed"] if sink_removed else []))


def role(action, qube, keep_running=False, remove=False) -> list:
    """Manage, guard or revoke; Add to AI space guards a qube outside it with
    this. The Guard button on a row is `guard_qube`. `remove`: revoke, then
    remove it (`--remove`), which kills it first."""
    if action not in ("manage", "guard", "revoke"):
        raise FormError(f"unknown action {action}")
    argv = write_cmd(action, _qube(qube, "the qube"))
    if keep_running:
        if action != "revoke":
            raise FormError("only revoke shuts a qube down")
        if remove:
            raise FormError("a removed qube is killed first: it cannot be left running")
        argv.append("--no-shutdown")
    if remove:
        if action != "revoke":
            raise FormError("only revoke removes a qube")
        argv.append("--remove")
    return argv


def guard_qube(qube) -> list:
    """The Guard button on a row: it guards only a qube the window showed in
    AI space, so it always sends `--only-in-ai-space`, and on one revoked
    since the view was read the command refuses rather than adding it to AI
    space."""
    return role("guard", qube) + ["--only-in-ai-space"]


def audit_rotate() -> list:
    return write_cmd("audit", "rotate")


def show_lead_firewall(key) -> list:
    """A project's lead firewall: its model, the rules accepted and the live
    ones. A read, run as the user whenever a project or its lead is selected."""
    return read_cmd("project", "firewall", _key(key), "--json")


def set_lead_model(key, model) -> list:
    """The lead's model endpoint changes, and its firewall becomes that
    endpoint, DNS when it is a host name, and nothing else."""
    return write_cmd("project", "firewall", _key(key), "--model", _model(model))


def set_lead_model_qube(key, model_qube) -> list:
    """The project's model becomes the self-hosted model qube `model_qube`:
    the lead loses its network, and the qube leaves p00, loses its network
    and is guarded. `none` takes the project's model qube away."""
    return write_cmd("project", "firewall", _key(key), "--model-qube",
                     _model_qube(model_qube, allow_none=True))


def set_lead_rules(key, rules) -> list:
    """The lead's firewall becomes exactly `rules`, each checked with the
    command's own check; each is one `--rule`."""
    rules = list(rules or ())
    why = firewall.rules_refusal(rules)
    if why:
        raise FormError(why)
    argv = write_cmd("project", "firewall", _key(key))
    for rule in rules:
        argv += ["--rule", rule]
    return argv


def accept_lead_rules(key) -> list:
    """The lead's live rules become the accepted ones; the qube does not change."""
    return write_cmd("project", "firewall", _key(key), "--accept-current")


def _pid(pid) -> str:
    """A proposal's number, as the command takes it."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise FormError("choose a proposal")
    return str(pid)


def show_proposal(pid) -> list:
    """One proposal in full, with what accepting it does to the fleet as it is
    now: a read, run as the user whenever a proposal is selected."""
    return read_cmd("proposal", "show", _pid(pid), "--json")


def accept_proposal(pid, sha256, tick=None) -> list:
    """`sha256` is the fingerprint the last `show` gave, so the command refuses a
    stored file that no longer hashes to what the operator read. `tick` is the
    second tick: the digest that `show` gave of the reasons on display, sent
    only when the operator ticked them, so the command refuses it for any
    other reasons it finds by then. None when one click is enough."""
    # The command's own shape for a fingerprint and a tick: the window never
    # sends one it would refuse, nor refuses one it would take.
    if not proposals.valid_fingerprint(sha256):
        raise FormError("the proposal has no fingerprint on show: read it again")
    if tick is not None and not proposals.valid_fingerprint(tick):
        raise FormError("the second tick on show is not one: read it again")
    argv = write_cmd("proposal", "accept", _pid(pid), "--sha256", sha256)
    if tick is not None:
        argv += ["--yes", tick]
    return argv


def reject_proposal(pid) -> list:
    return write_cmd("proposal", "reject", _pid(pid))


def _size(text, what: str, example: str) -> str:
    """A size checked with the command's own reader (`fleet.parse_size`, which
    `settings set` runs on the text it is given), so the form never sends one
    the command refuses, or refuses one it takes; sent as typed."""
    text = (text if isinstance(text, str) else "").strip()
    if not text:
        raise FormError(f"give {what}, e.g. {example}")
    try:
        fleet.parse_size(text)
    except fleet.ProjectError as e:
        raise FormError(f"{what}: {e}") from None
    return text


def settings_set(pool_cap=None, private_cap=None, birth_egress=None,
                 audit_keep_days=None) -> list:
    """Only what changed: None leaves a part as it is. `birth_egress` is an
    enrolled gateway, or `none`, which unsets it. `audit_keep_days`: a number
    of days or `off`, checked with the command's own reader. The command has
    no option for the hub, the mode, the audit mode or the name prefix."""
    if pool_cap is None and private_cap is None and birth_egress is None \
            and audit_keep_days is None:
        raise FormError("nothing changed")
    argv = write_cmd("settings", "set")
    if pool_cap is not None:
        argv += ["--pool-cap", _size(pool_cap, "the pool cap", "200G")]
    if private_cap is not None:
        argv += ["--private-cap", _size(private_cap, "the private-volume cap", "20G")]
    if birth_egress is not None:
        argv += ["--birth-egress", _network(birth_egress, "birth egress")]
    if audit_keep_days is not None:
        text = str(audit_keep_days).strip()
        if audit.parse_keep_days(text) is None:
            raise FormError(f"keep rotated audit logs: a number of days, 1 to "
                            f"{audit.KEEP_DAYS_MAX}, or off")
        argv += ["--audit-keep-days", text]
    return argv


def setup(pool_cap, private_cap) -> list:
    """The one-time setup of a fresh qmcp-mgmt: both caps are needed."""
    return write_cmd("setup", "--pool-cap", _size(pool_cap, "the pool cap", "200G"),
                     "--private-cap", _size(private_cap, "the private-volume cap", "20G"))


def setup_refusal(settings) -> str | None:
    """Set up already: the command would refuse, so OK is off and says why."""
    hub = (settings or {}).get("hub")
    if hub:
        return f"{names.MGMT} is set up already (the hub is {hub}): use Edit settings"
    return None


def setup_title() -> str:
    """The Set up form's title: this instance's qmcp-mgmt, by its name."""
    return f"Set up {names.MGMT}"


def restored_accept(qubes) -> list:
    """Accept the qubes the operator reviewed: one name, or the list an Accept
    all form showed. Never `--all`, which accepts whatever is held when the
    command runs, a qube the timer held after the last refresh included: what
    the form showed is what runs."""
    names = [qubes] if isinstance(qubes, str) or qubes is None else list(qubes)
    if not names:
        raise FormError("no held qube to accept")
    return write_cmd("restored", "accept", *[_qube(n, "the held qube") for n in names])


def restored_reject(qube) -> list:
    return write_cmd("restored", "reject", _qube(qube, "the held qube"))


#: Every builder the window calls. The parity test calls each one.
BUILDERS = (create_project, edit_project, remove_lead, change_lead, add_dump, move,
            delete_plan, delete_project, role, guard_qube,
            audit_rotate, show_proposal, accept_proposal,
            reject_proposal, show_lead_firewall, set_lead_model, set_lead_model_qube,
            set_lead_rules, accept_lead_rules, settings_set, setup, restored_accept, restored_reject, audit_tail)

#: Commands and options the window does not offer, and why the operator types
#: them. An entry covers everything under it. Adding one is a decision, not a
#: way to get the suite green.
CLI_ONLY = {
    ("audit", "--path"): "reads a log other than the live one, such as a rotated file; "
                         "the window shows the install's live log",
    ("audit", "--auto"): "the hourly rotation and removal: qmcp-audit.timer runs it, and the "
                         "window rotates by hand with Rotate",
    ("restored", "accept", "--all"): "accepts whatever is held when it runs, typed by hand; the window's Accept all names the qubes "
                                     "it showed, so a qube held after the last refresh is never "
                                     "accepted unseen",
}
#: Commands the window shows without running them, and where.
SHOWN_BY = {
    ("project", "show"): "the project's details pane: the same record, from `project list --json`",
    ("version",): "the Settings tab: `settings --json` carries the version",
}


# ======================================================================= what each read returns

#: Every field of a `list` row, as the details pane names it.
QUBE_FIELDS = (
    ("name", "Name"), ("state", "State"), ("klass", "Class"), ("template", "Template"),
    ("netvm", "Network"), ("power", "Power"),
    ("slot", "Slot badges"), ("lead", "Lead badge"),
    ("model", "Model qube of"), ("gateway", "Provides network"),
    ("proxy", "Project proxy"), ("dvmt", "Disposable template"), ("badges", "Badges"),
)
#: Every field of a `project list` row.
PROJECT_FIELDS = (
    ("slot", "Slot"), ("label", "Label"), ("lead", "Lead"), ("members", "Members"),
    ("used", "Disk used"), ("quota", "Disk quota"), ("templates", "Approved templates"),
    ("networks", "Worker networks (first is the default)"), ("dump", "Dump sink"),
    ("model", "Lead's model endpoint"), ("model_qube", "Lead's model qube"),
    ("lead_firewall", "Lead firewall you accepted"),
    ("blocked", "A create, revoke or move under way"),
)
#: Every field of `settings --json`.
SETTINGS_FIELDS = (
    ("hub", "Hub (fixed at install)"),
    ("name_prefix", "Reserved name prefix"), ("pool_cap", "Pool cap (all of AI space)"),
    ("ai_space_bytes", "AI space disk used"), ("private_cap", "Private-volume cap (one qube)"),
    ("birth_egress", "Birth egress"), ("gateways_enrolled", "Gateways enrolled"),
    ("version", "qubes-mcp version"),
    ("audit_mode", "Audit log (/etc/qmcp/audit-mode)"), ("audit_keep_days", "Keep rotated audit logs"),
)
#: Every field of a `check --json` finding, and of the document.
CHECK_FIELDS = (("status", "Status"), ("check", "Check"), ("detail", "Detail"))
CHECK_DOC_FIELDS = ("result", "findings")
#: Every field of an audit line the viewer shows, and those it does not.
AUDIT_FIELDS = (
    ("ts", "Time (UTC)"), ("caller", "Caller"), ("service", "Service"),
    ("ok", "OK"), ("args", "Request (as logged)"), ("error", "Refusal"),
    ("error_class", "Failure class"),
)
AUDIT_NOT_SHOWN = {
    "v": "the record's schema version",
}
SIZE_FIELDS = frozenset({"used", "quota", "pool_cap", "private_cap", "ai_space_bytes"})
#: Fields that hold firewall rules: shown a rule per line.
RULE_FIELDS = frozenset({"lead_firewall", "accepted", "live", "rules"})


def rules_text(rules, missing) -> Shown:
    """Firewall rules a rule per line. Not a list: `missing`, which says why
    there are none to show; an empty list is shown as one, so rules that were
    not read never pass for a firewall with no rules."""
    if not isinstance(rules, list):
        return esc(missing)
    return esc_items(rules) if rules else esc("(no rules)")


def field_text(key, value) -> Shown:
    if key in SIZE_FIELDS:
        return size(value)
    if key == "networks" and isinstance(value, list):
        return esc(["none" if n is None else n for n in value])
    if key in RULE_FIELDS:
        return rules_text(value, "none on record")
    if key == "gateways_enrolled" and value is None:
        return esc("not known: whether a qube is enrolled cannot be read")
    if key == "audit_mode":
        return esc(AUDIT_MODE_TEXT.get(value, AUDIT_MODE_UNREAD))
    if key == "audit_keep_days":
        return esc(keep_days_text(value))
    if key == "blocked":
        return esc(BLOCKED_TEXT.get(value, value))
    return esc(value)


# ======================================================================= parsing

class ReadError(Exception):
    pass


def _failed(result: Result) -> ReadError:
    detail = (result.err or result.out).strip().splitlines()
    return ReadError(f"{shlex.join(result.argv)} failed (status {result.rc}): "
                     f"{detail[-1] if detail else 'no output'}")


def parse_json(result: Result):
    try:
        return json.loads(result.out)
    except ValueError:
        raise _failed(result) from None


def parse_audit(result: Result) -> list:
    rows = []
    for line in result.out.splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            rec = {"unparseable": line[:200]}
        rows.append(rec if isinstance(rec, dict) else {"unparseable": line[:200]})
    if result.rc != 0 and not rows:
        raise ReadError(f"{shlex.join(result.argv)} failed (status {result.rc})")
    return rows


def audit_cells(rec: dict) -> list:
    if "unparseable" in rec:
        return [esc(v) for v in ("", "", "unparseable line", "", rec["unparseable"], "", "")]
    return [esc(rec.get(key)) if key != "ok" else esc(bool(rec.get("ok")))
            for key, _ in AUDIT_FIELDS]


def audit_detail(rec: dict) -> Shown:
    """One audit line in full, field by field, for the pane under the list."""
    if "unparseable" in rec:
        return Shown(f"unparseable line: {esc(rec['unparseable'])}")
    keys = [k for k, _ in AUDIT_FIELDS] + sorted(AUDIT_NOT_SHOWN)
    keys += sorted(k for k in rec if k not in keys)
    return Shown("\n".join(f"{esc(k)}: {esc(rec.get(k))}" for k in keys if k in rec))


def audit_hint(rows, status=None, caller=None) -> str:
    """What the pane under the audit list says before a line is selected.
    `status`: `audit status --json` as read, for the install's mode, or None
    when it was not read. `caller`: the one the rows were read for."""
    mode = status.get("mode") if isinstance(status, dict) else None
    if not rows and caller:
        return (f"No line of {caller} in the install's log. Choose every caller to see "
                f"the others'.")
    if not rows:
        if mode == "none":
            return ("This install keeps no audit log (install mode none, set in "
                    "/etc/qmcp/audit-mode): no qmcp audit line is written anywhere, so this tab stays "
                    "empty.")
        where = ("the install's RAM log (install mode ram), gone at shutdown" if mode == "ram"
                 else "the install's audit log")
        return (f"Nothing on {where} yet. It records every call the hub and the leads make to "
                f"qmcp's state-changing services, and every command of yours that changes "
                f"something, as caller operator: accepting and rejecting proposals included. A "
                f"rotation starts a new log with a line of its own.")
    first = rows[0] if isinstance(rows[0], dict) else {}
    if first.get("service") == "qmcp.audit-rotate":
        cont = (first.get("args") or {}).get("continues", "?")
        before = os.path.join(os.path.dirname(audit.LOG_PATH), cont)
        return (f"This log starts at a rotation. The lines before it are in {before}; "
                f"qmcp audit tail 200 --path {before} reads them. Select a line to "
                "see it in full.")
    return "Select a line to see it in full."


def settings_rows(values: dict) -> list:
    """(heading, text) for the Settings tab, every field of `settings --json`;
    `values` None: never read, and every field says so, never what an
    unreadable file would."""
    if values is None:
        return [(label, esc("not read: Refresh")) for _, label in SETTINGS_FIELDS]
    values = values if isinstance(values, dict) else {}
    return [(label, field_text(key, values.get(key))) for key, label in SETTINGS_FIELDS]


STATUS_ORDER = {"fail": 0, "error": 1, "warn": 2, "pass": 3}


def check_rows(doc: dict) -> list:
    """Findings, failures first, as escaped cells."""
    findings = doc.get("findings") if isinstance(doc, dict) else None
    rows = [f for f in findings or () if isinstance(f, dict)]
    rows.sort(key=lambda f: STATUS_ORDER.get(f.get("status"), 9))
    return [[esc(str(f.get("status", "?")).upper()), esc(f.get("check")), esc(f.get("detail"))]
            for f in rows]


def light(doc) -> str:
    """GREEN, FAILED, INCOMPLETE, or UNKNOWN when the check did not answer."""
    result = doc.get("result") if isinstance(doc, dict) else None
    return result if result in ("GREEN", "FAILED", "INCOMPLETE") else "UNKNOWN"


def light_text(doc) -> str:
    """What the light says."""
    return f"qmcp check: {light(doc)}"


# ======================================================================= the tree

#: The tree's columns: (row field, heading).
COLUMNS = (("name", "Name"), ("role", "Role"), ("state", "State"), ("klass", "Class"),
           ("template", "Template"), ("netvm", "Network"), ("power", "Power"))


class Node:
    """One row of the tree. `kind` is group, hub, project, slot, qube or ref
    (a project's lead or sink that is shown elsewhere, or missing)."""

    __slots__ = ("key", "kind", "cells", "children", "data")

    def __init__(self, key, kind, cells, data=None):
        self.key, self.kind, self.cells = key, kind, cells
        self.children: list = []
        self.data = data or {}

    def __repr__(self):
        return f"<Node {self.key}>"


def _cells(name, role, row=None) -> list:
    row = row or {}
    values = {"name": name, "role": role}
    return [esc(values[key] if key in values else row.get(key)) for key, _ in COLUMNS]


def _is_template_row(row) -> bool:
    return row.get("klass") == "TemplateVM" or bool(row.get("dvmt"))


#: What a `list` row holds for a value the command could not read.
UNREADABLE = fleet.UNREADABLE


def unread_row(row) -> bool:
    """A `list` row with a value the command could not read (`fleet.UNREADABLE`):
    its tags, class or role. The window places it by none of them and offers
    nothing on it: a failed read is never state."""
    return fleet.UNREADABLE in (row.get("state"), row.get("klass"), row.get("gateway"),
                                row.get("proxy"), row.get("dvmt"))


def badges(row) -> dict:
    """The badges the rulebook routes on, read from a `list` row."""
    tags = set(row.get("badges") or ())
    parts = [p for p in (projects.slot_badge_parts(t) for t in tags) if p]
    return {"umbrella": core.UMBRELLA in tags, "guarded": core.GUARDED in tags,
            "lead_tag": projects.LEAD in tags, "drop_box": projects.DROP_BOX in tags,
            "member": {s for k, s in parts if k == "proj"},
            "lead": {s for k, s in parts if k == "lead"},
            "dump": {s for k, s in parts if k == "dump"},
            "model": {s for k, s in parts if k == "model"},
            # The restore check's hold: the rulebook refuses every call into
            # the qube and out of it while it wears it.
            "held": core.QUARANTINE in tags,
            # The operator's tag that lets qmcp-mgmt read a qube outside AI
            # space: a gateway is enrolled only once it wears it.
            "use": core.USE_TAG in tags}


#: Why a qube is under Needs attention: (the Role column, the details pane).
#: Each but `held` and `unreadable` is a state `qmcp check` fails on; `held` is
#: one it warns on, since the review is the operator's, and `unreadable` is a
#: read that failed. The ones with an action: a gateway the operator can guard
#: from here, and a restored qube, held or not yet, to accept or reject.
ATTENTION = {
    "held": ("held for review",
             "held for your review: it came back from a backup or was copied by hand, so its "
             f"{core.ID_FEATURE} label did not match its UUID when the gate held it. The rulebook refuses every call into it and out "
             "of it, and the services will not operate it or create from it, until you accept it "
             "(it is labelled, the hold comes off and its badges stay) or reject it (every qmcp "
             "badge comes off; the qube stays)"),
    "unheld": ("restored, not held yet",
               f"its {core.ID_FEATURE} label is missing or not its own UUID: it came back from a backup or was copied "
               "by hand, and the gate's pass has not held it yet, so the rulebook still acts on "
               "its badges. qmcp check fails on it until the next pass holds it (Refresh runs "
               "one), or until you accept or reject it"),
    "hub": ("the hub in AI space", "the hub is in AI space"),
    "drop_box": ("drop box in AI space", f"a drop box ({projects.DROP_BOX}, or a sink badge) is in AI space"),
    "lead": ("lead badges, no record",
             "lead badges the records do not back: the rulebook acts on them"),
    "two_slots": ("in two slots", "member badges of two slots"),
    "template_member": ("template in a project", "a template or gateway wears a project's member badge"),
    "gateway": ("gateway not guarded",
                f"a gateway without {core.GUARDED}: the rulebook lets the hub run commands in it"),
    "outside": ("badges outside AI space", "slot badges outside AI space: the rulebook acts on them"),
    "sink": ("stray sink badge", "a sink badge that is not its record's"),
    "model_kind": ("model badge on a template or gateway",
                   "a model badge on a template, a disposable template, a disposable or a "
                   "gateway, which is never a model qube: the rulebook still lets the badge's "
                   f"lead reach it on port {projects.MODEL_PORT}"),
    "model_member": ("model qube in a slot",
                     "a model badge on a member of a slot, p00 included: a model qube is in no "
                     "slot. In one, it copies into the slot's members and its sink without a "
                     f"dialog, and the leads it serves reach a qube of that slot on port "
                     f"{projects.MODEL_PORT}"),
    "model_record": ("model badge, no record",
                     "a model badge its slot's record does not name: the rulebook still lets that "
                     f"slot's lead reach it on port {projects.MODEL_PORT}"),
    "model_network": ("model qube with a network",
                      "a model qube with a network: the leads it serves reach that network through "
                      "it, around the firewalls you accepted for them"),
    "model_template": ("model qube on a managed template",
                       "its template is one the hub manages (in AI space and not guarded): the hub "
                       "can change what runs in it at its next start"),
    "model_lead": ("lead with a network, model a qube",
                   "its project's model is a qube, so it has no network, and this lead was given "
                   "one: the project is no longer sealed. Set model qube... on the project, with "
                   "the same qube, takes the network away again (as qvm-prefs LEAD netvm '' does)"),
    "unreadable": ("cannot be read", "a read of its tags, class or role failed (for a model qube, "
                                     "its network or its template too), so the window offers "
                                     "nothing on it. A command reads it again and refuses what it "
                                     "still cannot read. Refresh"),
}


def _attention(code):
    return "attention", f"needs attention: {ATTENTION[code][0]}", code


def _and(items) -> str:
    """`a`, `a and b`, `a, b and c`."""
    items = [str(i) for i in items]
    return ", ".join(items[:-1]) + " and " + items[-1] if len(items) > 1 else "".join(items)


def model_role(slots, guarded=True, records_read=True) -> str:
    """A model qube's role: the slots it serves, shared when more than one,
    and not guarded while the operator has it managed."""
    role = f"model qube of {_and(sorted(slots))}"
    if len(slots) > 1:
        role += ", shared"
    if not guarded:
        role += ", not guarded"
    return role if records_read else role + " (records not read)"


def classify(row, records, hub=None, by_name=None, review=None):
    """(where, role, attention) for one qube, from its badges and the records.
    `where` is a slot, `templates`, `gateways`, `models`, `guarded`, `noslot`,
    `attention`, or None (not in the tree). `records` is None when they could
    not be read: then nothing is judged against them. `by_name` holds every
    `list` row by name: a model qube is judged by its template's row too.
    `review` is the qube's row of `restored list --json`, or None. A held
    qube is placed by its hold, in AI space or not (a sink comes back too),
    before anything its other badges say: the rulebook acts on none of them."""
    b = badges(row)
    name = row["name"]
    if unread_row(row):
        return _attention("unreadable")
    if b["held"]:
        return _attention("held")
    if isinstance(review, dict) and review.get("held") is False:
        return _attention("unheld")
    if row.get("state") is None:
        if b["member"] or b["lead"] or b["lead_tag"] or b["model"]:
            return _attention("outside")
        if b["dump"] and records is not None:
            slot = next(iter(b["dump"]))
            rec = records.get(slot)
            if len(b["dump"]) > 1 or rec is None or rec.get("dump") != name or not b["drop_box"]:
                return _attention("sink")
        return None, None, None
    if hub is not None and name == hub:
        return _attention("hub")
    if b["drop_box"] or b["dump"]:
        return _attention("drop_box")
    if b["lead_tag"] or b["lead"]:
        slot = next(iter(b["lead"])) if len(b["lead"]) == 1 else None
        # What the badges alone show (`core.lead_badges_agree`) is judged
        # whether or not the records were read; only the record waits for them.
        if not b["lead_tag"] or slot is None or b["member"] or b["guarded"] or b["model"]:
            return _attention("lead")
        if records is None:
            return slot, "lead (records not read)", None
        rec = records.get(slot)
        if rec is None or rec.get("lead") != name:
            return _attention("lead")
        # A lead whose model is a qube has none; one that was given a network
        # outside qmcp fails the check (one whose network does not read leaves it
        # incomplete, and is shown as the lead it is).
        if rec.get("model_qube") and row.get("netvm") not in (None, UNREADABLE):
            return _attention("model_lead")
        return slot, "lead", None
    if len(b["member"]) > 1:
        return _attention("two_slots")
    if b["member"] and (row.get("gateway") or _is_template_row(row)):
        return _attention("template_member")
    if row.get("gateway") and not b["guarded"]:
        return _attention("gateway")
    if b["model"]:
        return _model_place(row, b, records, by_name)
    if b["member"]:
        slot = next(iter(b["member"]))
        if row.get("proxy") is True:
            return slot, "proxy", None
        return slot, ("hub's qube" if slot == projects.HUB_SLOT else "worker"), None
    if row.get("gateway"):
        return "gateways", "gateway", None
    if _is_template_row(row):
        return "templates", ("disposable template" if row.get("dvmt") else "template"), None
    if row.get("state") == "guarded":
        return "guarded", "guarded", None
    return "noslot", "hub's qube, no slot", None


def _model_why(row, by_name=None, hub=None):
    """(kind, why) when the command refuses `row`'s qube as a model qube
    (`fleet.model_qube_refusal`), as far as `list` rows show it, in the
    command's order and words; None when they show no reason. `kind` is
    `unreadable` (a value it needs could not be read, its template's
    included), `hub`, `kind` (a class, a disposable template or a gateway),
    `drop_box`, `held` (held for review), `outside` (outside AI space: the
    command never brings one in), `lead`, `member` (of a project other than p00) or `template` (one
    the hub manages, anywhere in its template chain, read from `by_name`)."""
    if unread_row(row) or UNREADABLE in row.values():
        return "unreadable", "cannot be read now; refresh"
    if hub is not None and row.get("name") == hub:
        return "hub", "is the hub"
    klass = row.get("klass")
    if klass not in ("AppVM", "StandaloneVM"):
        return "kind", f"is a {klass}; a model qube is an AppVM or a StandaloneVM"
    if row.get("dvmt"):
        return "kind", "is a disposable template"
    if row.get("gateway"):
        return "kind", "provides network"
    b = badges(row)
    if b["drop_box"] or b["dump"]:
        return "drop_box", "is a drop box"
    if b["held"]:
        return "held", fleet.HELD_WHY
    if row.get("state") is None:
        return "outside", f"is outside AI space: guard it first (qmcp guard {row.get('name')})"
    if b["lead_tag"] or b["lead"]:
        return "lead", "is a lead"
    others = b["member"] - {projects.HUB_SLOT}
    if others:
        return "member", f"is a member of {', '.join(sorted(others))}"
    tpl, seen = row.get("template"), set()
    while tpl is not None and tpl not in seen:
        seen.add(tpl)
        trow = (by_name or {}).get(tpl)
        if trow is None or unread_row(trow) or trow.get("template") == UNREADABLE:
            return "unreadable", f"its template {tpl} cannot be read now; refresh"
        tb = badges(trow)
        if tb["umbrella"] and not tb["guarded"]:
            return "template", (f"its template {tpl} is one the hub manages (guard it, or use "
                                f"another)")
        tpl = trow.get("template")
    return None


def _model_place(row, b, records, by_name):
    """Where a qube that wears a model badge goes, in the tree: Model qubes
    when it is one as the rulebook and the records need it, else Needs
    attention for the first thing `qmcp check` fails on it
    (`fleet.model_qube_findings`); one that is not guarded is only warned
    about, and stays a model qube. The hub, a drop box and a lead were
    placed before this is asked."""
    why = _model_why(row, by_name)
    kind = why[0] if why else None
    if kind == "kind":
        return _attention("model_kind")
    if b["member"]:
        return _attention("model_member")
    if kind == "unreadable":
        return _attention("unreadable")
    if records is not None and any(
            not (records.get(s) or {}).get("label") or (records.get(s) or {}).get("model_qube")
            != row["name"] for s in b["model"]):
        return _attention("model_record")
    if row.get("netvm") is not None:
        return _attention("model_network")
    if kind == "template":
        return _attention("model_template")
    return "models", model_role(b["model"], b["guarded"], records is not None), None


def _qube_node(row, role, attention=None) -> Node:
    """A qube's row. Its Role cell adds what its blocking badge means
    (`qube_marks`); the role the window acts on stays as it is."""
    marks = qube_marks(row)
    shown_role = ", ".join([role] + marks) if marks else role
    return Node(f"qube:{row['name']}", "qube", _cells(row["name"], shown_role, row),
                dict(row, role=role, attention=attention))


def _ref(slot, what, name, role, shared=None) -> Node:
    """A project's lead, sink or model qube that is shown elsewhere, or
    missing: a key of its own, so no qube is ever two rows under one key.
    `shared`: what a model qube that serves other projects too means."""
    data = {"name": name, "role": role}
    if shared:
        data["shared"] = shared
    return Node(f"ref:{slot}:{what}", "ref", _cells(name, role), data)


def build_tree(fleet_rows, project_rows, settings, restored=None) -> list:
    """The tree: the hub with p00 and the qubes in no slot, the projects with
    their leads, workers, sinks and model qubes, templates, gateways, model
    qubes, other guarded qubes, and Needs attention: the qubes whose badges
    the rulebook acts on against the records, and those held for review (see
    `ATTENTION`); every other failure of `qmcp check` is on the Check tab. A
    model qube may serve several projects, so it has one row, under Model
    qubes, and each project it serves a reference to it. `project_rows` None
    means the records could not be read, and nothing is judged against them.
    `restored`: the rows of
    `restored list --json`, None when never read. `fleet_rows` None: the
    qubes were never read, and a recorded lead, sink or model qube is "not
    read", never "missing"; `settings` None: never read, and the hub is "not
    read", never "no hub"."""
    fleet_read, settings_read = fleet_rows is not None, settings is not None
    rows = [r for r in fleet_rows or () if isinstance(r, dict) and isinstance(r.get("name"), str)]
    by_name = {r["name"]: r for r in rows}
    records = None if project_rows is None else {
        p["slot"]: p for p in project_rows if isinstance(p, dict) and p.get("slot")}
    settings = settings or {}
    hub_name = settings.get("hub")
    buckets: dict = {}
    placed: dict = {}
    for row in rows:
        where, role, attention = classify(row, records, hub_name, by_name,
                                          restored_row(restored, row["name"]))
        if where is None:
            continue
        buckets.setdefault(where, []).append(_qube_node(row, role, attention))
        placed[row["name"]] = where

    gone = "missing" if fleet_read else "not read"

    def sink_child(slot, name):
        row = by_name.get(name)
        if row is None:
            return _ref(slot, "dump", name, f"dump sink ({gone})")
        if placed.get(name) == "attention":
            return _ref(slot, "dump", name, "dump sink (see Needs attention)")
        return _qube_node(row, "dump sink")

    def model_child(slot, name):
        row = by_name.get(name)
        if row is None:
            return _ref(slot, "model", name, f"model qube ({gone})")
        if placed.get(name) == "attention":
            return _ref(slot, "model", name, "model qube (see Needs attention)")
        if slot not in badges(row)["model"]:
            return _ref(slot, "model", name, "model qube (no badge: its lead cannot reach it)")
        return _ref(slot, "model", name, "model qube (see Model qubes)",
                    model_shared(records.get(slot), rows))

    hub = Node("hub", "hub", _cells(hub_name or ("(no hub)" if settings_read else "(not read)"),
                                    "hub"),
               {"name": hub_name})
    p00 = Node("slot:p00", "slot", _cells("p00", "the hub's own qubes"), {"slot": "p00"})
    p00.children = buckets.pop("p00", [])
    if records and records.get("p00", {}).get("dump"):
        p00.children.append(sink_child("p00", records["p00"]["dump"]))
    noslot = Node("group:noslot", "group", _cells("no slot", "hub-only, copies by dialog"))
    noslot.children = buckets.pop("noslot", [])
    hub.children = [p00] + ([noslot] if noslot.children else [])

    count = "?" if records is None else f"{len([s for s in records if s != 'p00'])} of 15"
    projects_node = Node("group:projects", "group", _cells("Projects", count))
    for slot in projects.PROJECT_SLOTS:
        rec = (records or {}).get(slot)
        members = buckets.pop(slot, [])
        if rec is None:
            if members:
                role = ("records not read" if records is None
                        else "no record: finish its delete")
                node = Node(f"slot:{slot}", "slot", _cells(slot, role),
                            {"slot": slot, "unknown": records is None})
                node.children = members
                projects_node.children.append(node)
            continue
        name = f"{slot} {rec.get('label')}"
        node = Node(f"project:{slot}", "project", _cells(name, project_role(rec)), dict(rec))
        leads = [m for m in members if m.data.get("role") == "lead"]
        lead_name = rec.get("lead")
        if lead_name and not leads:
            role = ("lead (see Needs attention)" if placed.get(lead_name) == "attention"
                    else f"lead ({gone})")
            leads = [_ref(slot, "lead", lead_name, role)]
        node.children = leads + [m for m in members if m.data.get("role") != "lead"]
        if rec.get("dump"):
            node.children.append(sink_child(slot, rec["dump"]))
        if rec.get("model_qube"):
            node.children.append(model_child(slot, rec["model_qube"]))
        projects_node.children.append(node)

    out = [hub, projects_node]
    for where, title, note in (("templates", "Templates", "the hub builds managed ones"),
                               ("gateways", "Gateways", "guarded"),
                               ("models", "Model qubes",
                                f"no network; their leads reach them on port {projects.MODEL_PORT}"),
                               ("guarded", "Other guarded", "reference only"),
                               ("attention", "Needs attention",
                                "qmcp check fails on these, or they wait for your review")):
        items = buckets.pop(where, [])
        if items:
            group = Node(f"group:{where}", "group", _cells(title, note))
            group.children = items
            out.append(group)
    for where, items in sorted(buckets.items()):          # a slot nothing expected
        group = Node(f"group:{where}", "group", _cells(where, "unexpected"))
        group.children = items
        out.append(group)
    return out


def walk(nodes):
    for node in nodes:
        yield node
        yield from walk(node.children)


def _row(fleet_rows, name):
    """The `list` row of `name`, or None."""
    return next((r for r in fleet_rows or () if isinstance(r, dict) and r.get("name") == name),
                None) if name else None


def model_shared(record, fleet_rows) -> str | None:
    """When a project's model qube serves other projects as well: which, and
    what sharing one means, in the command's words. None otherwise, and when
    its row is not on show or does not read."""
    q = (record or {}).get("model_qube")
    row = _row(fleet_rows, q)
    if row is None or unread_row(row):
        return None
    others = sorted(badges(row)["model"] - {record.get("slot")})
    return f"{q} also serves {', '.join(others)}: {fleet.SHARED_MODEL_WARNING}" if others else None


def model_notes(row, project_rows=None) -> list:
    """What to know about a model qube, under its role: the projects it
    serves, that one serving several is a path between them, and whether the
    hub may operate it now (the operator's maintenance window)."""
    b = badges(row)
    slots = sorted(b["model"])
    labels = {p.get("slot"): p.get("label") for p in project_rows or () if isinstance(p, dict)}
    serves = ", ".join(f"{s} {labels[s]}" if labels.get(s) else s for s in slots)
    who = "its lead reaches" if len(slots) == 1 else "the lead of each reaches"
    out = [("Serves", esc(f"{serves}: {who} it over qubes.ConnectTCP on port "
                          f"{projects.MODEL_PORT}"))]
    if len(slots) > 1:
        out.append(("Shared", esc(fleet.SHARED_MODEL_WARNING)))
    out.append(("Maintenance", esc(
        "guarded: the hub cannot operate it. Manage... opens it to the hub while it needs changes, "
        "and qmcp check warns until Guard... closes it again" if b["guarded"] else
        "not guarded: the hub may operate it (run commands in it as root, change it) until you "
        "guard it again with Guard...; qmcp check warns meanwhile")))
    return out


def details(node: Node, project_rows=None, fleet_rows=None, restored=None) -> list:
    """(heading, text) pairs for the details pane. `fleet_rows` say whether
    a project's model qube serves other projects too; `restored` the rows of
    `restored list --json` (None: never read), a qube's own under its role."""
    if node.kind == "qube":
        rows = [(label, field_text(key, node.data.get(key))) for key, label in QUBE_FIELDS
                if key in node.data]
        why = ATTENTION.get(node.data.get("attention"))
        notes = (model_notes(node.data, project_rows)
                 if str(node.data.get("role") or "").startswith("model qube") else [])
        return ([("Role", esc(node.data.get("role")))] + ([("Why", esc(why[1]))] if why else [])
                + restored_section(node.data, restored)
                + badge_notes(node.data) + proxy_notes(node.data, fleet_rows) + notes + rows)
    if node.kind == "project":
        out = [(label, field_text(key, node.data.get(key))) for key, label in PROJECT_FIELDS]
        shared = model_shared(node.data, fleet_rows)
        out += [("Its model qube is shared", esc(shared))] if shared else []
        return out
    if node.kind == "slot":
        return [("Slot", esc(node.data.get("slot")))]
    if node.kind == "ref":
        out = [("Role", esc(node.data.get("role"))), ("Name", esc(node.data.get("name")))]
        return out + ([("Shared", esc(node.data["shared"]))] if node.data.get("shared") else [])
    if node.kind == "hub":
        return [("Hub", esc(node.data.get("name")))]
    return []


PROXY_NOTE = ("It provides network to its own slot's members only. AI has root in it, so "
              "the firewall rules of every qube behind it are carried out by AI: what bounds "
              "them is the rules of the topmost proxy of its chain, carried out by the "
              "enrolled gateway above that one.")
BEHIND_PROXY_NOTE = ("Its network {net} is a project proxy that AI has root in, so its own "
                     "firewall rules are advisory: what bounds it is the rules of the topmost "
                     "proxy of {net}'s chain, carried out by the enrolled gateway above that one.")


def proxy_notes(row, fleet_rows=None) -> list:
    """What a project proxy means, on the proxy and on each qube behind it."""
    out = [("Proxy", esc(PROXY_NOTE))] if row.get("proxy") is True else []
    net = row.get("netvm")
    up = next((r for r in fleet_rows or () if r.get("name") == net), None) if net else None
    if up is not None and up.get("proxy") is True:
        out.append(("Behind a proxy", esc(BEHIND_PROXY_NOTE.format(net=net))))
    return out


#: The selection's changes that only take authority away, and whose command
#: decides everything itself: on while a refresh runs or after one failed.
#: (Revoke on a qube that left AI space since the view was read still sets
#: its default disposable template to none and kills it if it runs.) Guard
#: is one because the button sends `--only-in-ai-space` (`guard_qube`): without it,
#: on a qube revoked since the view was read, `qmcp guard` would add it to
#: AI space, guarded, where the hub lists it.
LOWERING = frozenset({"revoke", "guard", "reject_restored"})


def actions(node: Node | None, records: dict, firewall_pane=None, fleet_rows=None,
            hub=None) -> set:
    """The buttons that make sense for a selection. The command decides; a
    button left on is refused with the command's own reason. Reject restored
    is never offered for `hub`, the hub's name, which the command refuses
    (nor while the hub is not known, as it refuses then too). The lead's
    firewall buttons come from `firewall_pane`, the selected project's last
    firewall read, and only while it is that project's and read."""
    out = {"new_project", "add_to_ai_space"}
    if node is None:
        return out
    if firewall_pane is not None:
        out |= firewall_pane.actions(firewall_key(node, records), fleet_rows)
    if node.kind == "project":
        out |= {"edit_project", "delete_project"}
        # A lead held for review is accepted or rejected first: the command
        # refuses to change or remove it until then.
        if not held_row(node.data.get("lead"), fleet_rows):
            out.add("change_lead")
            if node.data.get("lead"):
                out.add("remove_lead")
        if not node.data.get("dump"):
            out.add("add_dump")
    elif node.kind == "slot" and node.key == "slot:p00":
        if not records.get("p00", {}).get("dump"):
            out.add("add_dump")
    elif node.kind == "slot" and not node.data.get("unknown"):
        out.add("finish_delete")
    elif node.kind == "qube":
        role, state = node.data.get("role") or "", node.data.get("state")
        attention = node.data.get("attention")
        if attention == "gateway":
            out.add("guard")
        # The command takes one not held yet too: it labels it, and the
        # hold, had it come, has nothing left to do.
        if attention in ("held", "unheld"):
            out.add("accept_restored")
            if hub is not None and node.data.get("name") != hub:
                out.add("reject_restored")
        if attention or state is None:
            return out
        # A proxy moves too (`qmcp project move` judges where it may go: one
        # that serves anyone stays in its slot), so its row offers Move.
        if (role in ("worker", "hub's qube", "hub's qube, no slot", "proxy")
                and node.data.get("klass") in fleet.WORKLOAD_KLASSES
                and not stopped_qube(node.data)):
            out.add("move")
        if state == "guarded" and role != "gateway":
            out.add("manage")
        # A model qube is managed only for its maintenance window, which Guard closes.
        if state == "managed" and (role in ("hub's qube, no slot", "template", "disposable template")
                                   or role.startswith("model qube")):
            out.add("guard")
        if not role.startswith("lead"):
            out.add("revoke")
    return out


def role_intro(action, row) -> str:
    """What Manage or Guard does to a qube, for the form that confirms it. A
    model qube's says what it means for the leads it serves: managed is the
    operator's maintenance window, during which the hub may operate it."""
    name = row.get("name")
    becomes, what = (("managed", "the hub may run commands in it as root and change it")
                     if action == "manage" else
                     ("guarded", "it is listed and referenced, never operated"))
    text = f"{name} becomes {becomes}: {what}."
    # Only a kind that can be a model qube is one, whatever it wears: Guard
    # never kills a gateway or a template.
    kind = row.get("klass") in ("AppVM", "StandaloneVM") and row.get("dvmt") is False \
        and row.get("gateway") is False
    serves = sorted(badges(row)["model"]) if kind else []
    if serves and action == "manage":
        text += (f" It stays the model qube of {_and(serves)}, and their leads still reach it on "
                 f"port {projects.MODEL_PORT}: this opens its maintenance window, and qmcp check "
                 f"warns until you guard it again.")
    elif serves:
        text += (f" It stays the model qube of {_and(serves)}; its maintenance window closes: if "
                 f"it runs, it is killed, and what the hub had running in it is stopped. Its files "
                 f"stay: what the hub left in /home, /usr/local or /rw (anywhere, in a "
                 f"StandaloneVM), and whatever is set to start from there runs at its next "
                 f"start.")
    return text


def remove_lead_intro(record) -> str:
    """What Remove lead does, for the form that confirms it."""
    return (f"Removes {record.get('lead')}: its badges, then the record, then the qube. The "
            f"project keeps its workers; only the hub reaches them until it has a new lead.")


def revoke_note(row) -> str:
    """What revoking a model qube means for the projects it serves, for the
    form that asks; empty for any other qube."""
    serves = sorted(badges(row or {})["model"])
    if not serves:
        return ""
    return (f"It is the model qube of {_and(serves)}: revoking takes its model badges too, so "
            f"their leads no longer reach it, and qmcp check warns until each project gets "
            f"another (Set model qube...).")


def slot_of(node: Node) -> str | None:
    if node.kind in ("project", "slot"):
        return node.data.get("slot")
    return None


def project_key(node: Node) -> str | None:
    """The name the command takes for a project node: its label, or the slot."""
    if node.kind == "project":
        return node.data.get("label") or node.data.get("slot")
    if node.kind == "slot":
        return node.data.get("slot")
    return None


def firewall_key(node: Node | None, records) -> str | None:
    """The project whose lead's firewall goes with a selection: a project, or
    the row of its lead (a lead its badges and record agree on). None for
    anything else."""
    if node is None:
        return None
    if node.kind == "project":
        return node.data.get("label") or None
    if node.kind == "qube" and node.data.get("role") == "lead":
        rec = (records or {}).get(node.data.get("slot"))
        if isinstance(rec, dict) and rec.get("lead") == node.data.get("name"):
            return rec.get("label") or None
    return None


# ======================================================================= proposals

#: Every field of a `proposal list --json` row, as the details pane names it;
#: `proposal show --json` carries each of them too.
PROPOSAL_FIELDS = (
    ("id", "Proposal"), ("state", "State"), ("type", "Type"), ("subject", "Subject"),
    ("title", "Title (written by AI)"), ("caller", "Submitted by"),
    ("submitted", "Submitted (UTC)"), ("expires", "Expires (UTC)"),
    ("sha256", "Fingerprint (sha256)"), ("problem", "Problem"),
    ("needs_closing", "Needs closing"),
)
#: The list's columns.
PROPOSAL_COLUMNS = (("id", "#"), ("state", "State"), ("type", "Type"), ("subject", "Subject"),
                    ("title", "Title (written by AI)"), ("submitted", "Submitted (UTC)"))
#: What `proposal show --json` adds to a list row and the pane shows on a line
#: of its own. The second tick's reasons are also in red beside the tick box.
PROPOSAL_SHOW_FIELDS = (("command", "Equivalent command"), ("second_tick", "Second tick"),
                        ("tick", "Second tick digest"), ("plan", "Plan"))
#: What it adds and the pane shows a line per part.
PROPOSAL_BY_PART = {
    "proposal": "a line per option (PROPOSAL_OPTIONS), headed for its type "
                "(PROPOSAL_OPTION_HEADINGS)",
    "before": "a line per part, now -> after (EDIT_FIELDS); a lead firewall's, the rules "
              "now and after (FIREWALL_CHANGE)",
    "after": "a line per part, now -> after (EDIT_FIELDS); a lead firewall's, the rules "
             "now and after (FIREWALL_CHANGE)",
    "decision": "a line per field (DECISION_FIELDS)",
}
#: Every option a proposal can carry (`proposals.normalise`), as the pane names
#: it, in this order. `type` and `title` are the fields above them.
PROPOSAL_OPTIONS = (
    ("label", "Label"), ("project", "Project"),
    ("lead", "Lead"), ("lead_class", "Lead class (standalone: its own copy of the root)"),
    ("lead_name", "Lead name"), ("lead_netvm", "Lead network"),
    ("model", "Lead's model endpoint"), ("model_qube", "Lead's model qube"),
    ("remove", "Remove the lead"), ("keep_old", "Keep the old lead as a worker"),
    ("add_old_network", "Add the old lead's network to the worker networks"),
    ("templates", "More approved templates"),
    ("networks", "Worker networks (first is the default)"), ("quota", "Workers' disk quota"),
    ("dump", "Also create its dump sink"),
    ("add_templates", "Templates to add"), ("remove_templates", "Templates to remove"),
    ("add_networks", "Worker networks to add"), ("remove_networks", "Worker networks to remove"),
    ("default_network", "New default worker network"),
    ("rules", "Lead firewall rules"),
    ("qube", "Qube"),
    ("shutdown", "Shut down"),
)
#: Where an option's heading depends on the type: the qube a proposal names is
#: managed or revoked, and the pane says which.
PROPOSAL_OPTION_HEADINGS = {
    ("qube-manage", "qube"): "Qube to manage",
    ("qube-revoke", "qube"): "Qube to revoke",
}


def option_heading(ptype, key) -> str:
    """The pane's heading for option `key` of a proposal of type `ptype`."""
    return PROPOSAL_OPTION_HEADINGS.get((ptype, key)) or dict(PROPOSAL_OPTIONS).get(key, key)


#: An edit's project record now and after accepting, a line per part.
EDIT_FIELDS = (("templates", "Templates, now -> after"),
               ("networks", "Worker networks, now -> after"),
               ("quota", "Quota, now -> after"))
#: A lead-firewall proposal's lead now and after accepting, one above the
#: other: `before` holds the model and the model qube, the accepted and live
#: rules, and why the live ones could not be read (shown in their line, in
#: place of the rules); `after` the model, the model qube and the rules it
#: sets, none for a model qube change, which writes no rules.
FIREWALL_CHANGE = (("model", "Lead's model, now -> after"),
                   ("model_qube", "Lead's model qube, now -> after"),
                   ("accepted", "Lead firewall now, as you accepted it"),
                   ("live", "Lead firewall now, live"),
                   ("read_error", "Lead firewall now, live"),
                   ("rules", "Lead firewall after accepting"))
#: Every field of a decision the pane shows, and those it does not.
DECISION_FIELDS = (("state", "Decision"), ("at", "Decided (UTC)"),
                   ("sha256", "Decided fingerprint"), ("report", "Report"))
DECISION_NOT_SHOWN = {
    "v": "the record's schema version",
    "id": "the proposal's number, shown above",
}
#: Beside a state word, where the word alone does not say it.
PROPOSAL_STATES = {
    "pending": "waiting for you",
    "accepting": "an accept is running its command",
    "expired": f"not decided within {proposals.EXPIRY_S // 86400} days; nothing ran",
    "unreadable": "its stored file does not read back",
}
#: Where a proposed lead comes from, in words.
LEAD_FROM = {"template": "a fresh qube from the template {}", "clone": "a clone of {}",
             "promote": "{}, promoted in place"}


def proposal_rows(rows) -> list:
    """The rows of `proposal list --json` that carry a number, newest first."""
    return [r for r in rows or () if isinstance(r, dict)
            and isinstance(r.get("id"), int) and not isinstance(r.get("id"), bool)]


def proposal_cells(row) -> list:
    """The list's cells. One that needs closing says so beside its state."""
    cells = []
    for key, _ in PROPOSAL_COLUMNS:
        value = row.get(key)
        if key == "state" and row.get("needs_closing") is True:
            value = f"{value}, needs closing"
        cells.append(esc(value))
    return cells


def proposals_tab(rows) -> str:
    """The tab's label: how many proposals wait for the operator, or `?` when
    the list has not been read."""
    if rows is None:
        return "Proposals (?)"
    return f"Proposals ({sum(1 for r in proposal_rows(rows) if r.get('state') == 'pending')})"


def parse_proposal(result: Result, pid) -> dict:
    """The answer of `proposal show N --json` about proposal `pid`, or ReadError:
    a show that failed is never taken for the proposal's state."""
    if not result.ok:
        raise _failed(result)
    doc = parse_json(result)
    if (not isinstance(doc, dict) or doc.get("id") != pid
            or not isinstance(doc.get("second_tick"), list)):
        raise ReadError(f"{shlex.join(result.argv)}: unexpected answer")
    return doc


def _reasons(doc) -> list:
    """Why accepting needs the second tick, as the command computed it when the
    proposal was read. The command computes it only while a proposal is
    pending."""
    if not isinstance(doc, dict) or doc.get("state") != "pending":
        return []
    reasons = doc.get("second_tick")
    return [str(r) for r in reasons] if isinstance(reasons, list) else []


def tick_of(doc):
    """The second tick `show` gave for the reasons on display: the digest that
    `accept --yes` takes back, or None when one click is enough."""
    if not isinstance(doc, dict) or doc.get("state") != "pending":
        return None
    tick = doc.get("tick")
    return tick if proposals.valid_fingerprint(tick) else None


def _needs_tick(doc) -> bool:
    return bool(_reasons(doc)) or tick_of(doc) is not None


def proposal_actions(doc, ticked=False) -> set:
    """Accept and Reject while a proposal is pending, Accept only once the
    second tick is given when the command says it needs one. Close for one the
    command says needs closing (`needs_closing`), which `reject` closes, but
    not while an accept is running: the command refuses that. Nothing in any
    other state: the proposal is closed."""
    if not isinstance(doc, dict):
        return set()
    if doc.get("state") == "pending":
        if _needs_tick(doc) and not ticked:
            return {"reject_proposal"}
        return {"accept_proposal", "reject_proposal"}
    if doc.get("needs_closing") is True and doc.get("state") != proposals.ACCEPTING:
        return {"close_proposal"}
    return set()


def closes_as(doc) -> str:
    """The state `reject` closes a proposal that needs closing in: one whose
    stored file does not read as rejected; an accept that never finished, or a
    decision file that does not read, as failed (its command may have run)."""
    return "rejected" if doc.get("state") == proposals.UNREADABLE else "failed"


def tick_key(doc):
    """What a second tick answers: the digest of these reasons, for this
    stored proposal. The window clears the tick when it changes. None when no
    tick can be given: then no box is offered, and while there are reasons
    Accept stays off."""
    tick = tick_of(doc)
    return (doc.get("id"), doc.get("sha256"), tick) if tick else None


def proposal_changed(opened, ident, pane, ticked) -> str | None:
    """Why a form opened on the show `opened` may no longer run `ident`, or
    None. Asked at OK: the pane's last show must still allow it, with the tick
    as it is now, and be the same proposal, fingerprint and second tick. A
    show that failed, is being read again, or reads differently refuses."""
    doc = pane.doc
    if (ident not in pane.actions(ticked) or not isinstance(doc, dict)
            or any(doc.get(k) != opened.get(k) for k in ("id", "sha256", "tick"))):
        return "the proposal changed since this form opened; read it again"
    return None


def second_tick_text(doc) -> Shown:
    """The reasons, one per line, for the red text above the tick box and in
    the form that accepts. Empty when one click is enough."""
    reasons = _reasons(doc)
    if not reasons:
        return esc("")
    return esc_lines("Accepting it needs the second tick:\n"
                     + "\n".join(f"- {r}" for r in reasons))


def _plain(key, value) -> str:
    """A record's value in plain words, for a line that is escaped once. A
    quota is exact, as the command takes it: whole GiB as `20G`, else bytes."""
    if key == "quota" and isinstance(value, int) and not isinstance(value, bool):
        return quota_text(value)
    if isinstance(value, list):
        return ", ".join("none" if v is None else str(v) for v in value) or "-"
    return "-" if value is None else str(value)


def _option_text(key, value) -> Shown:
    if key == "lead" and isinstance(value, dict) and value.get("from") in LEAD_FROM:
        return esc(LEAD_FROM[value["from"]].format(value.get("qube")))
    if key == "quota":
        return esc(_plain(key, value))      # exact: what the operator accepts is what runs
    if key == "model_qube" and value == "none":
        return esc("none: the project's model qube is taken away")
    if key == "shutdown" and isinstance(value, bool):
        return esc("yes: the command kills it if it runs" if value else
                   "no: it keeps running (--no-shutdown)")
    return field_text(key, value)


def firewall_change(before, after) -> list:
    """(heading, text) for a lead-firewall proposal: the model and the model
    qube now and after, then the rules the operator accepted, the live ones,
    and the ones accepting sets, a rule per line, one above the other. Live
    rules that were not read say why: they could not be read (and the error),
    or there was no lead's qube to read them from; never an empty list. A
    model qube change sets no rules, and says why. With no "after" (the
    change cannot apply), each "after" value points at the plan, which says
    why."""
    before = before if isinstance(before, dict) else {}
    known = isinstance(after, dict)
    after = after if known else {}
    h = dict(FIREWALL_CHANGE)

    def then(key):
        return _plain(key, after.get(key)) if known else "? (see Plan)"

    if isinstance(before.get("live"), list) or not before.get("read_error"):
        live = rules_text(before.get("live"), "not read: the project has no lead, or no qube "
                                              "of that name")
    else:
        live = esc(f"could not be read ({before['read_error']})")
    if not known:
        rules = esc("? (see Plan)")
    elif "model_qube" in after and after.get("rules") is None:
        rules = esc("(none: the lead has no network)" if after.get("model_qube") else
                    "(none: nothing is written to the lead)")
    else:
        rules = rules_text(after.get("rules"), "-")
    return [(h["model"], esc(f"{_plain('model', before.get('model'))} -> {then('model')}")),
            (h["model_qube"], esc(f"{_plain('model_qube', before.get('model_qube'))} -> "
                                  f"{then('model_qube')}")),
            (h["accepted"], rules_text(before.get("accepted"), "none on record")),
            (h["live"], live),
            (h["rules"], rules)]


def proposal_details(doc) -> list:
    """(heading, text) pairs for the pane beside the list: every field of the
    last `show`. The title is the hub's own words and its heading says so."""
    if not isinstance(doc, dict):
        return []
    out = []
    for key, heading in PROPOSAL_FIELDS:
        value = doc.get(key)
        if key in ("problem", "needs_closing") and not value:
            continue
        if key == "state" and value in PROPOSAL_STATES:
            value = f"{value}: {PROPOSAL_STATES[value]}"
        if key == "needs_closing":
            value = (f"yes: it cannot be accepted, and qmcp check warns about it until it is "
                     f"closed. Close records it as {closes_as(doc)}; nothing in the fleet "
                     f"changes.")
        out.append((heading, esc(value)))
    options = doc.get("proposal") if isinstance(doc.get("proposal"), dict) else {}
    named = {key for key, _ in PROPOSAL_OPTIONS} | {"type", "title"}
    out += [(option_heading(doc.get("type"), key), _option_text(key, options[key]))
            for key, _ in PROPOSAL_OPTIONS if key in options]
    out += [(key, esc(options[key])) for key in sorted(options) if key not in named]
    headings = dict(PROPOSAL_SHOW_FIELDS)
    if doc.get("command") is not None:
        out.append((headings["command"], esc(doc["command"])))
    if doc.get("state") == "pending":
        out.append((headings["second_tick"], esc("needed: the reasons are in red below"
                                                 if _needs_tick(doc) else
                                                 "not needed: one click is enough")))
    if doc.get("tick") is not None:
        out.append((headings["tick"], esc(doc["tick"])))
    before, after = doc.get("before"), doc.get("after")
    if doc.get("type") == "project-firewall":
        if isinstance(before, dict) or isinstance(after, dict):
            out += firewall_change(before, after)
    elif isinstance(before, dict):
        after = after if isinstance(after, dict) else None
        for key, heading in EDIT_FIELDS:
            then = _plain(key, after.get(key)) if after is not None else "? (see Plan)"
            out.append((heading, esc(f"{_plain(key, before.get(key))} -> {then}")))
    if doc.get("plan") is not None:
        out.append((headings["plan"], esc(doc["plan"])))
    decision = doc.get("decision")
    if isinstance(decision, dict):
        for key, heading in DECISION_FIELDS:
            value = decision.get(key)
            if key == "report":
                lines = [str(line) for line in value] if isinstance(value, list) else []
                out.append((heading, esc_lines("\n".join(lines)) if lines else esc(None)))
            else:
                out.append((heading, esc(value)))
        known = {k for k, _ in DECISION_FIELDS} | set(DECISION_NOT_SHOWN)
        out += [(f"decision {k}", esc(decision[k])) for k in sorted(decision) if k not in known]
    return out


def _subject(doc) -> str:
    """What a proposal is about, for a form's words."""
    return str(doc["subject"]) if doc.get("subject") else "-"


def accept_intro(doc) -> str:
    """What accepting does, for the form that asks before it runs."""
    command = doc.get("command")
    runs = (f"The equivalent command: {command}" if command else
            "It edits the project's record as it is when the command runs: see the lines "
            "now -> after beside the list.")
    if doc.get("type") == "project-firewall":
        runs += (" It changes what the lead can reach on the network: compare its firewall "
                 "now and after accepting, beside the list.")
    tick = (" The second tick goes with it: if the command finds other reasons than the ones "
            "in red, it refuses and runs nothing; if it finds none, one click was enough and "
            "it runs." if tick_of(doc) else "")
    return (f"Accepts proposal {doc.get('id')} from {doc.get('caller')}: {doc.get('type')} "
            f"{_subject(doc)}. Its command runs as you would type it and checks the fleet as it is "
            f"when it runs. Once it runs, the proposal closes: accepted, or failed with the "
            f"command's report.{tick} {runs}")


def reject_intro(doc) -> str:
    return (f"Closes proposal {doc.get('id')} from {doc.get('caller')}: {doc.get('type')} "
            f"{_subject(doc)}, without running anything. The hub learns only that it was "
            f"rejected.")


def close_intro(doc) -> str:
    """What closing a proposal that needs closing does, for its form. It runs
    the same `reject` as Reject does."""
    return (f"Proposal {doc.get('id')} cannot be accepted, and qmcp check warns about it until "
            f"it is closed. Why: {doc.get('problem') or 'not given'}. Close runs qmcp proposal "
            f"reject {doc.get('id')}, which changes nothing in the fleet and records the "
            f"proposal as {closes_as(doc)}. A decision file that does not read is kept beside "
            f"the new one, never deleted.")


class ReadPane:
    """What one selection reads when it is selected (a proposal's `show`, a
    lead's firewall), as its last read answered.

    A read that fails keeps the last one that read (of the same selection,
    never another's), says so, and turns that selection's changes off until
    one reads again: a failed read must never pass for its state. Each read
    is numbered, so one that answers late never replaces a newer one."""

    def __init__(self) -> None:
        self.key = None          # what is selected
        self.doc = None          # its last read that answered
        self.read_at = None      # when that read ran
        self.error = None        # why the latest read failed, or None
        self.reading = False     # a read is running
        self._seq = 0

    def parse(self, result):
        """The answer about `self.key`, or ReadError."""
        raise NotImplementedError

    def select(self, key):
        """Select `key` (None: nothing), or read the selected one again.
        Returns the number its read answers with, or None."""
        if key != self.key:
            self.doc, self.read_at, self.error = None, None, None
        self.key = key
        self._seq += 1
        self.reading = key is not None
        return self._seq if self.reading else None

    def stale(self) -> None:
        """A refresh has started: anything may have changed since the last
        read, the operator's own change included. Nothing is allowed until the
        selection is read again, and a read already running is not taken,
        since it may have read before the change."""
        if self.key is not None:
            self._seq += 1
            self.reading = True

    def answer(self, seq, result, when=None) -> bool:
        """Take the answer of read `seq`. False, changing nothing, when another
        read was asked for since."""
        if seq != self._seq or self.key is None:
            return False
        self.reading = False
        try:
            doc = self.parse(result)
        except ReadError as e:
            self.error = str(e)
            return True
        self.doc, self.read_at, self.error = doc, when, None
        return True


class ProposalPane(ReadPane):
    """The proposal selected on the Proposals tab, as its last `show` read it.
    A show that fails turns Accept and Reject off until one reads again."""

    @property
    def pid(self):
        """The selected proposal's number."""
        return self.key

    def parse(self, result):
        return parse_proposal(result, self.key)

    def actions(self, ticked=False) -> set:
        """Accept and Reject, only from a show that read and is not being read
        again."""
        if self.reading or self.error is not None:
            return set()
        return proposal_actions(self.doc, ticked)

    def note(self, listed=True) -> str:
        """The line above the pane. `listed`: whether the list holds any
        proposal, or None when it has not been read."""
        if self.pid is None:
            if listed is None:
                return "The proposals have not been read."
            return ("Select a proposal to read it in full. Nothing it asks for changes until "
                    "you accept it." if listed else "No proposals from the hub.")
        if self.reading:
            return f"Reading proposal {self.pid}..."
        if self.error is not None:
            kept = f" Showing it as read at {self.read_at}." if self.doc is not None else ""
            return (f"Could not read proposal {self.pid}: {self.error}.{kept} Accept and "
                    f"Reject are off until it reads.")
        return f"Proposal {self.pid}, read at {self.read_at}."


# ======================================================================= gateways

#: Every field of a `gateway list --json` row, as the details pane names it.
GATEWAY_FIELDS = (
    ("name", "Gateway"),
    ("problem", "Problem"), ("in_ai_space", "In AI space"),
    ("upstream", "Upstream (its own network)"),
    ("upstream_ignores_firewall", "Its upstream ignores its firewall rules"),
    ("used_by", "AI qubes on it"), ("projects", "Projects that list it"),
)
#: The list's columns: (key, heading); `used` and `notes` are composed.
GATEWAY_COLUMNS = (("name", "Gateway"), ("upstream", "Upstream"), ("used", "In use"),
                   ("notes", "Notes"))
#: Beside an enrolled gateway whose own upstream is a Whonix gateway, which
#: hands its clients' traffic to Tor inside itself and applies none of their
#: firewall rules (measured on Qubes 4.3.1 with Whonix 18).
UPSTREAM_IGNORES = "its own firewall rules have no effect upstream"
#: The line above the Gateways tab's list.
GATEWAYS_NOTE = ("The networks AI space may use: a project lists some of them for its workers, "
                 "a lead is born on one, and the hub's own creates use one. A router of your "
                 f"own is enrolled when it provides network and you tag it {core.USE_TAG} in "
                 f"dom0 (qvm-tags QUBE add {core.USE_TAG}); taking the tag off unenrolls it. "
                 "Neither changes any other qube.")


def gateways_note(rows) -> str:
    """The line above the Gateways tab's list; `rows` None: never read."""
    if rows is None:
        return "The enrolled gateways have not been read."
    if not gateway_list(rows):
        return (GATEWAYS_NOTE + " None is enrolled: AI space can use no network until you "
                "enroll one.")
    return GATEWAYS_NOTE


def gateway_list(rows) -> list:
    """The rows of `gateway list --json` that carry a name."""
    return [r for r in rows or () if isinstance(r, dict) and isinstance(r.get("name"), str)]


def enrolled(gw_rows) -> list:
    """The enrolled gateways' names."""
    return sorted(r["name"] for r in gateway_list(gw_rows))


def gateway_notes(row) -> list:
    """What to know about an enrolled gateway before using it: that the
    command's checks no longer pass it, and that its upstream ignores its
    rules or that this cannot be read now."""
    out = []
    if row.get("problem"):
        out.append(f"NOT USABLE: {row['problem']}")
    if row.get("upstream_ignores_firewall") is True:
        out.append(UPSTREAM_IGNORES)
    elif row.get("upstream_ignores_firewall") == UNREADABLE:
        out.append("whether its upstream ignores its firewall rules cannot be read now; refresh")
    return out


def gateway_cells(row) -> list:
    """The list's cells. A gateway that is not usable, or whose upstream
    ignores its rules, says so on its row."""
    used = f"{len(row.get('used_by') or ())} qube(s)"
    if row.get("projects"):
        used += f"; listed by {', '.join(str(p) for p in row['projects'])}"
    values = {"used": used, "notes": "; ".join(gateway_notes(row))}
    return [esc(values[key] if key in values else row.get(key)) for key, _ in GATEWAY_COLUMNS]


def gateway_details(row) -> list:
    """(heading, text) for the pane beside the list: every field of the row."""
    if not isinstance(row, dict):
        return []
    out = []
    for key, heading in GATEWAY_FIELDS:
        value = row.get(key)
        if key == "problem":
            value = (f"NOT USABLE: {value}. qmcp check fails on it until that is fixed or its "
                     f"{core.USE_TAG} tag comes off" if value else "none: AI space may use it")
        elif key == "upstream_ignores_firewall":
            value = (f"yes: {UPSTREAM_IGNORES}. Its upstream, {row.get('upstream')}, is a "
                     f"Whonix gateway, which sends its clients' traffic to Tor inside itself "
                     f"and applies none of their firewall rules" if value is True
                     else "cannot be read now; refresh" if value == UNREADABLE else "no")
        elif key in ("used_by", "projects") and not value:
            value = "none"
        out.append((heading, esc(value)))
    return out


def network_choices(gw_rows) -> list:
    """The networks a form offers a project or a lead: none first, then the
    enrolled gateways, the only ones the command takes. One that no longer
    qualifies is still listed and marked (`network_text`), so a list can be
    rid of it; the command refuses choosing it."""
    return ["none"] + enrolled(gw_rows)


def network_text(name, gw_rows) -> str:
    """A network as a form lists it: its name, and what to know about it."""
    if name == "none":
        return "none"
    row = next((r for r in gateway_list(gw_rows) if r["name"] == name), None)
    if row is None:
        return f"{name} (not enrolled)"
    notes = gateway_notes(row)
    return f"{name} ({'; '.join(notes)})" if notes else name


def lead_network(source, origin, lead_netvm, fleet_rows):
    """The network a new lead will have, for the line under the fields, as
    the command works it out (`fleet._lead_network`): a fresh lead's is the
    one chosen, or none; a promoted lead keeps its own (it may read
    `<unreadable>`), since no network moves, unless it is given none. The
    command refuses what it refuses."""
    lead_netvm = lead_netvm or None
    if source in ("promote", "existing"):
        row = next((r for r in fleet_rows or () if isinstance(r, dict)
                    and r.get("name") == origin), None)
        current = row.get("netvm") if row else None
        return None if lead_netvm == "none" else current
    return None if lead_netvm in (None, "none") else lead_netvm


def lead_info(network, carried=None, change=False, qube=None, project_qube=None) -> str:
    """The line under the lead's fields: where it will be, and what that asks
    of the model field. `change`: a new lead of a project, which takes the
    project's model, `carried`, when none is typed, and with no network keeps
    the project's model qube, `project_qube`. `qube`: a self-hosted model
    chosen instead ("" keeps `project_qube`, "none" takes it away); then the
    lead has no network."""
    if qube is not None:
        if qube == "none":
            return (f"The lead will have no network and no model: {project_qube} stops being the "
                    f"project's model qube. It needs no firewall.")
        if not (qube or project_qube):
            return ("The lead will have no network: a lead whose model is a qube has none. "
                    "Choose its model qube.")
        return (f"The lead will have no network: a lead whose model is a qube has none. It "
                f"reaches {qube or project_qube} on port {projects.MODEL_PORT}, and needs no "
                f"firewall.")
    if network == fleet.UNREADABLE:
        return ("The lead's network cannot be read now: a promoted lead keeps its own, and the "
                "command reads it again when OK runs it.")
    if network is None:
        if change and project_qube:
            return (f"The lead will have no network: leave the endpoint empty. It needs no "
                    f"firewall, and reaches the project's model qube {project_qube}.")
        return "The lead will have no network: leave the model empty. It needs no firewall."
    text = (f"The lead will be on {network}: qmcp writes its firewall to allow its model "
            f"endpoint, DNS when that is a host name, and nothing else.")
    if not change:
        return text + " Give its model endpoint."
    if project_qube:
        return text + (f" Give its model endpoint: a remote model replaces the project's model "
                       f"qube {project_qube}.")
    return text + (f" Left empty, the model is the project's, {carried}." if carried
                   else " The project has no model on record: give one.")


# ======================================================================= model qubes

#: Why a model-qube field offers nothing to choose.
NO_MODEL_QUBE = ("no qube here can be a model qube: an AppVM or a StandaloneVM in AI space that "
                 "is no disposable template, gateway, drop box, lead or member of a project but "
                 "p00, is not held for review, on no template the hub manages (a qube of yours outside AI space joins it "
                 "with qmcp guard NAME, once it has no network or sits on an enrolled gateway)")
#: Why it offers nothing when the hub is not known: the command refuses every qube then.
NO_HUB = ("the hub is not known (Settings: the hub file cannot be read), so the command refuses "
          "every model qube until it reads")


def no_model_qube(hub) -> str:
    """Why a model-qube field offers nothing to choose."""
    return NO_MODEL_QUBE if hub else NO_HUB


def model_qube_choices(fleet_rows, hub=None) -> list:
    """The qubes a form offers as a project's model qube: those the command
    would take (`fleet.model_qube_refusal`), as far as their `list` rows show
    it. Never one outside AI space: the command takes only a qube already in
    it. A row with a value that could not be read is not offered, nor one
    whose template's row does not read, and nothing is while the hub is not
    known; the command checks everything again when it runs."""
    if not hub:
        return []
    rows = [r for r in fleet_rows or () if isinstance(r, dict) and isinstance(r.get("name"), str)]
    by_name = {r["name"]: r for r in rows}
    return sorted(r["name"] for r in rows if _model_why(r, by_name, hub) is None)


def model_qube_text(row, slot=None) -> str:
    """A qube as a model-qube field lists it: its name, where it is, and the
    slots it serves already (`slot`'s own: the project's model qube now)."""
    b = badges(row)
    notes = [str(row.get("state"))]
    if projects.HUB_SLOT in b["member"]:
        notes.append("in p00")
    if row.get("netvm") is not None:
        notes.append(f"on {row['netvm']}")
    if slot in b["model"]:
        notes.append(f"{slot}'s model qube now")
    others = sorted(b["model"] - {slot})
    if others:
        notes.append(f"serves {', '.join(others)}")
    return f"{row['name']} ({'; '.join(notes)})"


def model_qube_options(fleet_rows, hub=None, slot=None, current=None, keep=False) -> list:
    """(id, text) for a form's model-qube field: every qube the command
    would take (`model_qube_choices`), said where it is and whom it serves.
    With `keep` (a lead change), first, the project's model qube now,
    `current`, kept as it is (id ""), and it is not listed again; with a
    `current`, last, taking it away (id "none")."""
    rows = {r["name"]: r for r in fleet_rows or () if isinstance(r, dict)
            and isinstance(r.get("name"), str)}
    out = [("", f"keep {current}, the project's model qube now")] if keep and current else []
    out += [(n, model_qube_text(rows[n], slot)) for n in model_qube_choices(fleet_rows, hub)
            if not (keep and n == current)]
    if current:
        out.append(("none", f"none: take {current} away; the lead reaches no model"))
    return out


def chosen_model_qube(choice, current=None) -> str:
    """The self-hosted model a form sends: a qube's name, "none", or "" to
    keep `current`, the project's model qube now. Nothing chosen is refused."""
    if choice is None or (choice == "" and not current):
        raise FormError("choose the model qube, or a remote endpoint")
    return choice


def model_qube_red(qube, lead=None, slot=None, fleet_rows=()) -> str:
    """What a form says in red before OK when `qube` becomes the model qube
    of `slot` (None: a project not made yet): that `lead`, the qube that will
    lead it, loses its network, since a lead whose model is a qube has none;
    and that `qube` already serves another project, with the command's own
    warning of what that means. Empty when neither, or when no qube is
    chosen."""
    if not qube or qube == "none":
        return ""
    lines = []
    lrow = _row(fleet_rows, lead)
    net = lrow.get("netvm") if lrow else None
    if net not in (None, UNREADABLE):
        lines.append(f"{lead} loses its network ({net}): a lead whose model is a qube has none, "
                     f"and going back to a remote model takes a new lead.")
    qrow = _row(fleet_rows, qube)
    others = sorted(badges(qrow)["model"] - {slot}) if qrow and not unread_row(qrow) else []
    if others:
        lines.append(f"WARNING: {qube} also serves {', '.join(others)}: "
                     f"{fleet.SHARED_MODEL_WARNING}")
    return "\n".join(lines)


def model_qube_info(qube, fleet_rows=(), slot=None, current=None) -> str:
    """What OK does to the chosen model qube, in the order the command does
    it (`fleet._set_model_qube`), or what taking `current` away does."""
    if qube is None:
        return ""
    if qube == "none":
        return (f"{current} loses {projects.model_badge(slot) if slot else 'its badge'} and stops "
                f"serving the project; it stays as it is otherwise. The lead reaches no model.")
    if qube == "":
        return f"{current} stays the project's model qube."
    row = _row(fleet_rows, qube)
    if row is None:
        return ""
    b, steps = badges(row), []
    if projects.HUB_SLOT in b["member"]:
        steps.append("leaves p00")
    if row.get("netvm") is not None:
        steps.append(f"loses its network ({row['netvm']})")
    if not b["guarded"]:
        steps.append("is guarded (the hub can no longer operate it)")
    if not b["guarded"] or not b["model"]:
        # The command spares only a guarded qube that already serves a project.
        steps.append("is killed if it runs")
    badge = projects.model_badge(slot) if slot else "the project's model badge"
    head = f"{qube} {_and(steps)}; then it" if steps else f"{qube}"
    return (f"{head} is recorded and wears {badge}, and the lead reaches it on port "
            f"{projects.MODEL_PORT}.")


def old_lead_network(record, fleet_rows, gw_rows, keep_old, add_old_network) -> str:
    """What happens to the old lead's network, in words, as the command
    decides it: kept as a worker, it keeps its network if the project lists
    it; otherwise the tick adds that network to the list, and without the
    tick it goes to no network. Raises FormError where the command refuses."""
    old = record.get("lead")
    if add_old_network and not keep_old:
        raise FormError("the old lead's network can be added only when it is kept as a worker")
    row = next((r for r in fleet_rows or () if isinstance(r, dict) and r.get("name") == old),
               None) if old else None
    if not keep_old or row is None:
        return ""
    net, label = row.get("netvm"), record.get("label")
    if net == fleet.UNREADABLE:
        raise FormError(f"the network of the old lead {old} cannot be read")
    if net is None:
        return f"{old} has no network, and keeps none as a worker."
    if net in (record.get("networks") or ()):
        return f"{old} is on {net}, which {label} lists: it keeps it as a worker."
    if add_old_network:
        if len(record.get("networks") or ()) >= projects.MAX_NETWORKS:
            raise FormError(f"the project lists {projects.MAX_NETWORKS} networks already; take "
                            f"one off before adding the old lead's")
        return (f"{old} is on {net}, which {label} does not list: the tick adds {net} to the "
                f"worker networks, and {old} keeps it.")
    return (f"{old} is on {net}, which {label} does not list: without the tick it goes to no "
            f"network as a worker.")


# ======================================================================= a lead's firewall

#: The fields of `project firewall NAME --json` that say whose firewall it is,
#: shown together on one line (a project's details show its slot and lead
#: already, so lines of their own would repeat those headings).
FIREWALL_OF = ("project", "slot", "lead")
#: Its other fields, a line each, as the view names them.
FIREWALL_FIELDS = (
    ("model", "Model endpoint"), ("model_qube", "Model qube"), ("accepted", "Rules you accepted"),
    ("live", "Rules it has now (live)"), ("read_error", "Live rules not read"),
    ("same", "Live rules are the ones you accepted"),
)


def parse_firewall(result: Result, key) -> dict:
    """The answer of `project firewall NAME --json` about project `key`, or
    ReadError: a read that failed is never taken for the lead's firewall."""
    if not result.ok:
        raise _failed(result)
    doc = parse_json(result)
    if (not isinstance(doc, dict) or key not in (doc.get("project"), doc.get("slot"))
            or any(k not in doc for k in FIREWALL_OF + tuple(k for k, _ in FIREWALL_FIELDS))
            or any(doc[k] is not None and not isinstance(doc[k], list)
                   for k in ("accepted", "live"))):
        raise ReadError(f"{shlex.join(result.argv)}: unexpected answer")
    return doc


def live_text(doc) -> Shown:
    """The lead's live rules, or why there are none to show: rules that were
    not read are never shown as an empty list."""
    live = doc.get("live")
    if isinstance(live, list):
        return rules_text(live, "")
    if doc.get("read_error"):
        return esc(f"could not be read ({doc['read_error']})")
    if not doc.get("lead"):
        return esc("none: the project has no lead")
    return esc(f"not read: no qube {doc['lead']} was found")


def same_text(doc) -> Shown:
    if doc.get("same") is True:
        return esc("yes")
    if not isinstance(doc.get("live"), list) or not isinstance(doc.get("accepted"), list):
        return esc("not known: the rules you accepted or the live ones are missing")
    return esc("no: they differ, and qmcp check fails on it while the lead has a network")


def firewall_details(doc) -> list:
    """(heading, text): every field of the read, the rules a rule per line."""
    if not isinstance(doc, dict):
        return []
    out = [("Lead firewall of", esc(f"{doc.get('project')} ({doc.get('slot')}), lead "
                                    f"{doc.get('lead') or 'none'}"))]
    for key, heading in FIREWALL_FIELDS:
        value = doc.get(key)
        if key == "read_error":
            if value is None:
                continue
            text = esc(value)
        elif key == "accepted":
            text = rules_text(value, "none on record")
        elif key == "live":
            text = live_text(doc)
        elif key == "same":
            text = same_text(doc)
        else:
            text = esc(value)
        out.append((heading, text))
    return out


def held_row(name, fleet_rows) -> bool:
    """Whether `name`'s `list` row wears the hold: the command refuses a lead
    change, removal or firewall change while the lead is held, and a held
    gateway as birth egress."""
    row = _row(fleet_rows, name)
    return row is not None and badges(row)["held"]


def firewall_actions(doc, fleet_rows=None) -> set:
    """Set model qube for any project read, one with no lead yet included, as
    the command takes it; Set rules and Set model while the project has a lead;
    Accept current rules on the same terms, while its live rules were read,
    hold some, and are not the ones accepted. The command decides the rest."""
    if not isinstance(doc, dict):
        return set()
    # A held lead's firewall waits for the review; taking the project's model
    # qube away does not, as the command takes it (`fleet.model_qube_refusal`).
    if not doc.get("lead") or held_row(doc.get("lead"), fleet_rows):
        return {"set_model_qube"}
    out = {"set_model_qube", "set_rules", "set_model"}
    live = doc.get("live")
    if isinstance(live, list) and live and doc.get("same") is not True:
        out.add("accept_rules")
    return out


class FirewallPane(ReadPane):
    """The lead firewall of the project selected on the Qubes tab (the
    project, or its lead's row), as its last `project firewall NAME --json`
    read it. A read that fails keeps the last one of that project and turns
    its firewall changes off until one reads again."""

    def parse(self, result):
        return parse_firewall(result, self.key)

    def actions(self, key=None, fleet_rows=None) -> set:
        if key is None or key != self.key or self.reading or self.error is not None:
            return set()
        return firewall_actions(self.doc, fleet_rows)

    def note(self) -> str:
        if self.key is None:
            return ""
        if self.reading:
            return f"reading: qmcp project firewall {self.key} --json"
        if self.error is not None:
            kept = f" Showing it as read at {self.read_at}." if self.doc is not None else ""
            return f"could not be read: {self.error}.{kept} Its changes are off until it reads."
        return f"read at {self.read_at}: qmcp project firewall {self.key} --json"


def firewall_section(pane, key, fleet_rows=None) -> list:
    """The rows under a selection's details: how the lead's firewall was
    read, then every field of that read. Nothing for a selection without a
    lead firewall, or before the pane is this selection's."""
    if key is None or pane.key != key:
        return []
    return [("Lead firewall", esc(pane.note()))] + firewall_details(pane.doc)


def firewall_changed(opened, ident, pane, fleet_rows=None) -> str | None:
    """Why a form opened on the read `opened` may no longer run `ident`, or
    None. Asked at OK: the pane must still allow it, with the fleet as it is
    now, and hold the same project, lead, model and rules, read again since
    if a refresh ran."""
    doc = pane.doc
    if (not isinstance(opened, dict)
            or ident not in pane.actions(opened.get("project"), fleet_rows)
            or not isinstance(doc, dict)
            or any(doc.get(k) != opened.get(k)
                   for k in ("project", "slot", "lead", "model", "model_qube", "accepted", "live"))):
        return ("the lead's firewall is being read again, or changed since this form opened: "
                "look at it again, and open the form again")
    return None


def rules_compare(doc, after=None, after_heading="After OK") -> list:
    """The rules side by side, for a form that changes a lead's firewall:
    the ones the operator accepted and the live ones, as the view read them,
    and `after` (rules, or why there are none yet) where the form knows it."""
    cols = [("Accepted now", rules_text(doc.get("accepted"), "none on record")),
            ("Live now", live_text(doc))]
    if after is not None:
        cols.append((after_heading, rules_text(after, "") if isinstance(after, list)
                     else esc(after)))
    return cols


def model_rules(text):
    """The rules `--model text` writes into the lead, or why there are none yet."""
    text = (text or "").strip()
    if not text:
        return "type the endpoint, host:port"
    try:
        return firewall.endpoint_rules(firewall.model_text(text))
    except firewall.FirewallError as e:
        return str(e)


def typed_rules(text, shown=()) -> list:
    """The rules typed into a form, a line each, blank lines skipped. A line
    left as the window showed one of `shown` is that rule exactly: a rule the
    window shows escaped is sent as it is, never as its escaped form."""
    back = {str(esc(rule)): rule for rule in shown}
    return [back.get(line.strip(), line.strip()) for line in str(text).splitlines()
            if line.strip()]


def model_intro(doc) -> str:
    return (f"Sets the model endpoint of {doc.get('lead')}, the lead of {doc.get('project')}: its "
            f"firewall becomes that endpoint, DNS when it is a host name, and nothing else, and "
            f"the project's record keeps the endpoint as its model (now "
            f"{doc.get('model') or 'none'}). This changes what the lead can reach on the "
            f"network: compare the rules below.")


def model_qube_intro(doc) -> str:
    """What Set model qube does, for its form."""
    now = (f"the model qube {doc['model_qube']}" if doc.get("model_qube") else
           f"the endpoint {doc['model']}" if doc.get("model") else "none")
    lead = (f"its lead, {doc['lead']}," if doc.get("lead") else
            "its lead, when it has one,")
    return (f"Makes a qube the self-hosted model of {doc.get('project')}: {lead} reaches it over "
            f"qubes.ConnectTCP on port {projects.MODEL_PORT}, and has no network, since a lead "
            f"whose model is a qube has none. In this order: the badge "
            f"{projects.model_badge(str(doc.get('slot')))} comes off any other qube, the lead "
            f"loses its network, the qube leaves p00, loses its network, is guarded and is "
            f"killed if it runs (unless it already serves a project as a guarded model qube), "
            f"the record names it (a model endpoint on record goes, with the rules you accepted "
            f"for the lead), and only then does it wear the badge. none takes the project's "
            f"model qube away. The project's model now: {now}.")


def rules_intro(doc) -> str:
    return (f"The firewall of {doc.get('lead')}, the lead of {doc.get('project')}, becomes "
            f"exactly these rules, one per line in qubesd's format, as under Live now (e.g. "
            f"action=accept proto=tcp dsthost=example.com dstports=443). Blank lines are "
            f"skipped. The model on record does not change. This changes what the lead can "
            f"reach on the network: compare the rules below.")


def accept_rules_intro(doc, read_at=None) -> str:
    return (f"Records the rules {doc.get('lead')} has now as the ones you accept for it; "
            f"nothing on the qube changes, and from then on, while the lead has a network, qmcp "
            f"check compares its live rules with these. Only rules in qmcp's rule format can be "
            f"accepted (no comment or expire, at most 32). The command reads the live rules again when it runs; as read at "
            f"{read_at or '?'}, they are the ones under Live now.")


# ======================================================================= the blocking badge

#: What a qube's blocking badge means, as the rulebook routes on it: (badge,
#: the mark the Role cell adds, the details pane's line).
BADGE_MARKS = (
    (projects.BLOCKED, "BLOCKED",
     f"wears {projects.BLOCKED}: a create, a revoke or a move of it has not finished, and the "
     "rulebook refuses every call into it and out of it. qmcp check names it; run the "
     "command again, or take the badge off in dom0 once qmcp check is clean"),
)
#: A project's `blocked`, in words.
BLOCKED_TEXT = {
    True: f"yes: its lead or a member wears {projects.BLOCKED} (a create, a revoke or a move of it "
          "has not finished); qmcp check names it",
    False: "no",
    None: "not known: its members could not be read",
}


def qube_marks(row) -> list:
    """The marks a qube's blocking badge gives it in the tree, from its `list`
    row: the badges the rulebook routes on, whatever the records say."""
    tags = set(row.get("badges") or ())
    return [mark for badge, mark, _ in BADGE_MARKS if badge in tags]


def badge_notes(row) -> list:
    """(heading, text) for the details pane: what the blocking badge a qube
    wears means."""
    tags = set(row.get("badges") or ())
    return [(mark[0].upper() + mark[1:].lower(), esc(text)) for badge, mark, text in BADGE_MARKS
            if badge in tags]


def project_role(rec) -> str:
    """A project's Role cell: `project`, and whether a create, revoke or move
    in it has not finished."""
    if rec.get("blocked") is True:
        return "project, BLOCKED"
    if rec.get("blocked") is None:
        return "project, blocked: not known"
    return "project"


def parse_gate(result: Result):
    """`gate --json`: the restore check's pass as one object (exit 3 with one
    is a pass that ran, part of it unjudged). Raises ReadError when it did not
    answer as one, and for null, which the command prints when the restore
    check could not run: a refresh without it is no refresh."""
    if result.rc not in (0, 3):
        raise _failed(result)
    try:
        doc = json.loads(result.out)
    except ValueError:
        raise ReadError("gate: not JSON") from None
    if doc is None:
        raise ReadError("gate: the restore check could not run")
    if not isinstance(doc, dict):
        raise ReadError("gate: unexpected answer")
    return doc


def _names(fleet_rows) -> set:
    return {r["name"] for r in fleet_rows or () if isinstance(r, dict)
            and isinstance(r.get("name"), str)}


# ======================================================================= choices for the forms

def lead_templates(fleet_rows) -> list:
    """A TemplateVM in AI space (`fleet._lead_template`): a guarded one is the
    stronger choice for a lead, since the hub cannot edit it."""
    return sorted(r["name"] for r in fleet_rows if r.get("klass") == "TemplateVM"
                  and r.get("state") is not None and not unread_row(r)
                  and not badges(r)["held"])


def hubs_own_qubes(fleet_rows, hub=None) -> list:
    """Managed AppVMs and StandaloneVMs of the hub's (p00 or no slot): a lead's
    clone source or a qube to promote. Never a model qube, even one managed for
    its maintenance, nor one held for review: the command refuses both
    (`fleet._hubs_own_qube`)."""
    out = []
    for r in fleet_rows:
        if (r.get("state") == "managed" and r.get("klass") in fleet.WORKLOAD_KLASSES
                and not r.get("dvmt")
                and not r.get("gateway") and not r.get("lead") and not r.get("model")
                and (r.get("slot") in (None, projects.HUB_SLOT)) and r.get("name") != hub
                and not badges(r)["held"]):
            out.append(r["name"])
    return sorted(out)


def existing_leads(fleet_rows, project_rows) -> list:
    """Managed AppVMs and StandaloneVMs that wear `qmcp-lead` and one slot's
    lead badge with no record for that slot: a 1.x project's lead after the
    migration, which `project create --lead-existing` re-enters
    (`fleet._existing_lead`); never one held or blocked, which it refuses."""
    recorded = {r.get("slot") for r in project_rows or () if isinstance(r, dict)}
    out = []
    for r in fleet_rows or ():
        slot = r.get("slot") if isinstance(r, dict) else None
        if (r.get("state") == "managed" and r.get("klass") in fleet.WORKLOAD_KLASSES
                and r.get("lead") is True and isinstance(slot, str) and slot in projects.PROJECT_SLOTS
                and slot not in recorded and not r.get("model") and not badges(r)["held"]
                and projects.BLOCKED not in (r.get("badges") or ())):
            out.append(r["name"])
    return sorted(out)


def _approvable_row(r) -> bool:
    """`fleet.approvable_template` from a list row: a template or disposable
    template in AI space."""
    return r.get("state") is not None and _is_template_row(r)


def approved_template_choices(fleet_rows) -> list:
    """TemplateVMs and disposable templates in AI space, none held for review
    (`fleet._check_templates` refuses the rest)."""
    return sorted(r["name"] for r in fleet_rows if _approvable_row(r)
                  and not r.get("gateway") and not unread_row(r) and not badges(r)["held"])


#: The Add form's words. qmcp-mgmt sees no qube outside its scope, so the
#: list holds only qubes the operator already gave the adopt tag in dom0:
#: adopting is the operator's own typed line, which names the qube.
ADD_INTRO = ("Managed: the hub may run commands in it as root and change it. Guarded: listed "
             "and used as a reference, never operated. A qube that provides network can only "
             "be guarded. qmcp sees no qube outside its scope, so one you want to add is listed "
             f"here only once you have run, in a dom0 terminal: qvm-tags QUBE add "
             f"{core.ADOPT_TAG}")


def outside_choices(fleet_rows, hub=None, sinks=()) -> list:
    """Qubes a role action can bring into AI space: outside it, not the hub,
    not a dump sink, not held for review (the command refuses one)."""
    return sorted(r["name"] for r in fleet_rows if r.get("state") is None
                  and r.get("name") not in (hub, *sinks) and not unread_row(r)
                  and not badges(r)["held"])


def move_targets(records: dict) -> list:
    """(command target, shown text): p00, each project, or no slot."""
    out = [("p00", "p00, the hub's own qubes")]
    for slot in projects.PROJECT_SLOTS:
        rec = records.get(slot)
        if rec is not None and rec.get("label"):
            out.append((rec["label"], f"{slot} {rec['label']}"))
    out.append(("none", "no slot (hub-only, copies by dialog)"))
    return out


def stopped_qube(row) -> bool:
    """Wears qmcp-blocked: a create, a revoke or a move of it has not
    finished, and the commands that would start or move it refuse it."""
    tags = row.get("badges") if isinstance(row, dict) else None
    return isinstance(tags, list) and projects.BLOCKED in tags


def move_tick(current, target_slot) -> str | None:
    """Why the Move form's tick is needed, in its words, or None: when `qmcp
    project move` without `--yes` would refuse (`fleet.move`): out of one
    slot into another (no slot is not a slot). `current`: the qube's slot as
    the view has it."""
    current = current or None
    if current == target_slot:
        return None
    if current is not None and target_slot is not None:
        return f"tick the box: it leaves {current}"
    return None


# ======================================================================= qubes back from a backup

#: Every field of a `restored list --json` row the details pane shows, as it
#: names it, in order. A row the command could not judge has `unreadable`
#: and the name only.
RESTORED_FIELDS = (
    ("held", "Held for review"), ("label", f"Its {core.ID_FEATURE} label"),
    ("badges", "Badges it came back with"),
    ("role", "Its badges make it"), ("held_for", "Held for its network"),
    ("agrees", "Agrees with the records"), ("why", "Where they disagree"),
)
RESTORED_UNREAD = ("unreadable", "Restore check")
#: Fields of a row the pane leaves out, and why.
RESTORED_NOT_SHOWN = {"name": "the qube's own: the pane it is shown in is that qube's"}
#: A row's `label`, in words.
LABEL_TEXT = {
    "none": "none: no label from qmcp, so its badges did not come from this install "
            "(badged outside qmcp, or back from an older backup)",
    "another qube's": "another qube's UUID: it came back from a backup, or is a copy of a qube "
                      "qmcp labelled",
    "its own": "its own UUID, though it is held: an accept that labelled it and stopped before "
               "lifting the hold, or a hold put on by hand; accepting lifts the hold",
}
#: What `agrees` and `why` say when the command could not read the records.
RECORDS_UNREAD = ("not known: the command could not read the project records, so it judged the "
                  "badges against none; refresh")
#: A qube that wears the hold and has no row: its label is its own.
HELD_LABELLED = (f"it wears the hold, but its {core.ID_FEATURE} label is its own, so qmcp restored list has "
                 "no row for it: the hold stayed on after an accept, or was put on by hand. "
                 "Accept restored... lifts it, and its badges stay")


def _restored_shape(row) -> bool:
    if not isinstance(row, dict) or not isinstance(row.get("name"), str):
        return False
    if "unreadable" in row:
        return isinstance(row["unreadable"], str)
    # `agrees` and `why` are null when the command could not read the records:
    # not known, never "disagrees".
    return (isinstance(row.get("held"), bool) and isinstance(row.get("label"), str)
            and isinstance(row.get("badges"), list) and isinstance(row.get("role"), str)
            and (row.get("held_for") is None or isinstance(row.get("held_for"), str))
            and (row.get("agrees") is None or isinstance(row.get("agrees"), bool))
            and (row.get("why") is None or isinstance(row.get("why"), list)))


def parse_restored(result: Result) -> list:
    """The rows of `restored list --json`, or ReadError: a list that failed is
    never "nothing came back". When the command cannot read the project
    records it still prints its rows, judged against none, and says so on
    stderr alone. So when anything is on stderr, no row's `agrees` or `why` is
    taken as said (each becomes None, shown as not known); what the badges
    and the label show stands."""
    if not result.ok:
        raise _failed(result)
    doc = parse_json(result)
    if not isinstance(doc, list) or not all(_restored_shape(r) for r in doc):
        raise ReadError(f"{shlex.join(result.argv)}: unexpected answer")
    if (result.err or "").strip():
        doc = [r if "unreadable" in r else dict(r, agrees=None, why=None) for r in doc]
    return doc


def restored_row(rows, name):
    """The row of `restored list --json` about `name`, or None."""
    return next((r for r in rows or () if isinstance(r, dict) and r.get("name") == name),
                None) if name else None


def held_rows(rows) -> list:
    """The rows Accept all names: every qube held, as read."""
    return [r for r in rows or () if isinstance(r, dict) and r.get("held") is True
            and "unreadable" not in r]


def restored_text(key, value) -> Shown:
    """One field of a `restored list` row, as the details pane says it."""
    if key == "held":
        return esc("yes: the rulebook refuses every call into it and out of it until you accept "
                   "or reject it" if value is True else
                   "NOT YET: the rulebook still acts on its badges until the gate's next pass "
                   "holds it, and qmcp check fails on it" if value is False else value)
    if key == "label":
        return esc(LABEL_TEXT.get(value, value))
    if key == "held_for":
        return esc("no" if value is None else
                   f"yes: {value}. Accept refuses it until that qube is accepted or rejected; "
                   f"accepting it releases the qubes held only for it")
    if key == "badges":
        return esc(value if value else "none")
    if key == "agrees":
        return esc("yes, as the records are now" if value is True else
                   "NO: accepted, it keeps badges the records do not back, and qmcp check fails "
                   "on them" if value is False else RECORDS_UNREAD)
    if key == "why":
        if not isinstance(value, list):
            return esc(RECORDS_UNREAD)
        return esc("; ".join(str(w) for w in value) if value else "-")
    return esc(value)


def restored_details(row) -> list:
    """(heading, text) for a row of `restored list --json`: every field it has."""
    if not isinstance(row, dict):
        return []
    if RESTORED_UNREAD[0] in row:
        return [(RESTORED_UNREAD[1], esc(
            f"cannot be read: {row[RESTORED_UNREAD[0]]}. Whether it came back from a backup is "
            f"not known, and qmcp check reports the read; refresh"))]
    return [(heading, restored_text(key, row.get(key))) for key, heading in RESTORED_FIELDS]


def restored_section(row, restored) -> list:
    """What the details pane says of a qube's review, under its role: its row
    of `restored list` when it has one; for a qube that wears the hold and has
    none, why; nothing for any other. `restored` None: never read."""
    rec = restored_row(restored, (row or {}).get("name"))
    if rec is not None:
        return restored_details(rec)
    if not badges(row or {})["held"]:
        return []
    if restored is None:
        return [("Restore review", esc("its row of qmcp restored list has not been read; "
                                       "refresh"))]
    return [("Restore review", esc(HELD_LABELLED))]


def review_state(name, fleet_rows, restored):
    """What a form to accept or reject `name` is opened on, and asked again at
    OK: whether its badges hold it, and its row of `restored list`."""
    row = _row(fleet_rows, name)
    return (row is not None and badges(row)["held"], restored_row(restored, name))


def review_changed(opened, now) -> str | None:
    """Why a form to accept or reject a qube may no longer run, or None."""
    if opened != now:
        return ("the qube's review changed since this form opened: look at it again, and open "
                "the form again")
    return None


def accept_restored_intro(name, rec) -> str:
    """What accepting one qube does, for the form that asks."""
    if not isinstance(rec, dict):
        return (f"{name} wears the hold, though its {core.ID_FEATURE} label is its own. Accepting lifts "
                f"the hold, and it keeps its badges, which the rulebook then acts on.")
    text = (f"{name} came back from a backup or was copied by hand: its {core.ID_FEATURE} label is not "
            f"its own UUID. Accepting labels it with its own UUID and lifts the hold, if it is "
            f"held.")
    if "unreadable" in rec:
        text += " It keeps the badges it came back with"
    else:
        rest = [str(b) for b in rec.get("badges") or ()]
        text += (f" It keeps the badges it came back with "
                 f"({', '.join(rest) or 'none'}), which make it {rec.get('role')}")
    text += (": from then on the rulebook acts on them, and qmcp check judges them against "
             "the project records.")
    return text


def accept_restored_red(rec) -> str:
    """In red before OK: badges that disagree with the records, or that the
    command could not judge against them."""
    if isinstance(rec, dict) and rec.get("held_for"):
        return (f"It is held for its network: {rec['held_for']}. The command refuses to accept "
                f"it until that qube is accepted or rejected; accepting that one releases it.")
    if not isinstance(rec, dict) or "unreadable" in rec or rec.get("agrees") is True:
        return ""
    if rec.get("agrees") is None:
        return ("Whether its badges agree with the project records is not known: the command "
                "could not read them. Refresh before you accept it.")
    return (f"Its badges disagree with the project records as they are now: "
            f"{'; '.join(str(w) for w in rec.get('why') or ())}. Accepted, it acts on them, and "
            f"qmcp check fails until the badges or the records change.")


def reject_restored_intro(name) -> str:
    return (f"Takes every qmcp badge off {name} but {core.GUARDED}, which it keeps: {core.UMBRELLA}, "
            f"{projects.DROP_BOX} and each qmcp- badge, the ones the rulebook routes on first and the hold "
            f"last; its qmcp label is removed. It leaves AI space and "
            f"any project; {core.GUARDED} only keeps AI space out of it. The qube and its data "
            f"stay.")


def reject_restored_red(name, rec) -> str:
    worn = rec.get("badges") if isinstance(rec, dict) and "unreadable" not in rec else None
    return (f"Every qmcp badge but {core.GUARDED} comes off {name}"
            + (f": {', '.join(str(b) for b in worn)}" if worn else "")
            + f". It is out of AI space and every project afterwards, and keeps {core.GUARDED}.")


def accept_all_intro(rows) -> str:
    """What Accept all does, with the qubes it names as read: a text of several
    lines (the form shows it through `esc_lines`)."""
    lines = ["Accepts exactly the qubes below, by name (qmcp restored accept QUBE...): each is "
             "labelled with its own UUID, its hold comes off, and it keeps the badges it came "
             "back with, which the rulebook then acts on. A "
             "qube the restore check holds after this window last read is not in the list and "
             "stays held until you look at it.",
             "Held now, as this window last read it:"]
    lines += [f"- {r['name']}: {r.get('role')} "
              f"({', '.join(str(b) for b in r.get('badges') or ()) or 'no badges'})"
              for r in held_rows(rows)]
    return "\n".join(lines)


def accept_all_red(rows) -> str:
    """In red before OK: each held qube whose badges disagree with the
    records, or that could not be judged against them."""
    lines = []
    for r in held_rows(rows):
        if r.get("agrees") is None:
            lines.append(f"{r['name']}: whether its badges agree with the project records is "
                         f"not known; refresh")
        elif r.get("agrees") is False:
            lines.append(f"{r['name']}: {'; '.join(str(w) for w in r.get('why') or ())}")
    if not lines:
        return ""
    return "\n".join(["Accepted, these keep badges the project records do not back, and qmcp "
                      "check fails on them:"] + lines)


def held_names(rows) -> list:
    """What an Accept all form is opened on, and asked again at OK."""
    return sorted(r["name"] for r in held_rows(rows))


def held_state(rows) -> list:
    """What an Accept all form shows of each held qube (its whole row of
    `restored list`: role, badges, whether the records back them), asked again
    at OK, as the single-qube form asks `review_state`."""
    return sorted(json.dumps(r, sort_keys=True) for r in held_rows(rows))


def held_changed(opened, rows) -> str | None:
    """Why an Accept all form opened on the held qubes' rows `opened`
    (`held_state`) may no longer run, or None: none is held now, or another
    set is, or a row the form showed reads differently now."""
    if held_state(rows) != opened:
        return ("the qubes held changed since this form opened: look at them again, and open "
                "the form again")
    return None


# ======================================================================= the audit log's modes and gauge

#: How the Settings tab says the install's audit mode (/etc/qmcp/audit-mode).
AUDIT_MODE_TEXT = {
    "disk": f"disk: {audit.LOG_PATH}, rotated daily, rotated files removed by age "
            f"(/etc/qmcp/audit-mode changes it)",
    "ram": "ram: the lines go to the RAM log under /run/qmcp/audit, gone at shutdown "
           "(/etc/qmcp/audit-mode changes it)",
    "none": "none: no qmcp audit line is written, of any call (/etc/qmcp/audit-mode changes "
            "it)",
}
AUDIT_MODE_UNREAD = ("not known: /etc/qmcp/audit-mode does not read, so every line goes to RAM "
                     "until it does (qmcp check fails)")


def keep_days_field(value) -> str:
    """The keep-days setting as the form shows it, and sends it back: empty
    when it did not read."""
    if value == "off" or (isinstance(value, int) and not isinstance(value, bool)):
        return str(value)
    return ""


def keep_days_text(value) -> str:
    if value == "off":
        return "off: rotated logs are never removed"
    if isinstance(value, int) and not isinstance(value, bool):
        return (f"{value} days: the hourly timer removes a rotated log once it is older, by its "
                f"age, never its size")
    return ("not known: /etc/qmcp/audit-keep-days does not read, so no rotated log is removed "
            "(qmcp check fails)")


#: Every field of `audit status --json`, as the gauge names it.
AUDIT_STATUS_FIELDS = (
    ("mode", "Install mode"), ("keep_days", "Keep rotated logs"), ("log", "Log"),
    ("log_bytes", "Log size"), ("rotated", "Rotated logs"), ("ram", "RAM log"),
    ("free_bytes", "Free under the log"),
    ("principals", "Principals"), ("needed_bytes", "A full budget for that long needs"),
    ("budgets", "Budget used this day (24 h of qmcp-mgmt's uptime)"),
)


def _mib(n) -> str:
    return "not known" if not isinstance(n, int) or isinstance(n, bool) else \
        f"{n / 1024 ** 2:.1f} MiB"


def rotate_intro(status) -> str:
    """What Rotate does, for the form that asks: the install's log, as the
    mode puts it."""
    mode = status.get("mode") if isinstance(status, dict) else None
    where = ("the install's RAM log under /run/qmcp/audit (install mode ram)" if mode == "ram"
             else "the install's audit log")
    return (f"Moves {where} aside and starts a new one, whose first line names the file it "
            f"continues.")


def audit_gauge(doc) -> list:
    """(heading, text, fraction or None) per row of the Audit tab's gauge:
    the log and its files, the free space under it, and each
    principal's budget today. `doc` None: never read, and it says so, never
    a size it did not read. A fraction is how full a bar is (0..1)."""
    if not isinstance(doc, dict):
        return [("Audit log", "not read: Refresh", None)]
    rows = [("Install mode", AUDIT_MODE_TEXT.get(doc.get("mode"), AUDIT_MODE_UNREAD), None),
            ("Keep rotated logs", keep_days_text(doc.get("keep_days")), None),
            ("Log", f"{doc.get('log')}: {_mib(doc.get('log_bytes'))}", None)]
    rotated = doc.get("rotated") if isinstance(doc.get("rotated"), list) else []
    total = [r.get("bytes") for r in rotated if isinstance(r, dict)]
    rows.append(("Rotated logs", f"{len(rotated)} file(s), "
                 + (_mib(sum(total)) if all(isinstance(b, int) for b in total) else "not known"),
                 None))
    ram = doc.get("ram") if isinstance(doc.get("ram"), list) else []
    if ram:
        rows.append(("Chains in RAM", ", ".join(f"{r.get('name')} {_mib(r.get('bytes'))}"
                                                for r in ram if isinstance(r, dict)), None))
    free = doc.get("free_bytes")
    rows.append(("Free under the log",
                 f"{_mib(free)} free" if isinstance(free, int) and free >= 0 else "not known",
                 None))
    need = doc.get("needed_bytes")
    if isinstance(need, int):
        rows.append(("A full budget for that long needs",
                     f"{_mib(need)} for {doc.get('principals')} principal(s)"
                     + ("; more than is free" if isinstance(free, int) and need > free else ""),
                     None))
    for b in doc.get("budgets") if isinstance(doc.get("budgets"), list) else []:
        if not isinstance(b, dict):
            continue
        used, cap = b.get("lines_today"), b.get("budget")
        if isinstance(used, int) and isinstance(cap, int) and cap > 0:
            rows.append((f"Budget: {b.get('caller')}", f"{used} of {cap} lines this day",
                         min(1.0, used / cap)))
        else:
            rows.append((f"Budget: {b.get('caller')}", "its counter does not read: its changes "
                         "are refused (qmcp check)", None))
    return rows


# ======================================================================= settings

SETUP_INTRO = (
    f"Once, in a fresh {names.MGMT} (qmcp setup): it writes the hub file, naming this instance's "
    "hub as the policy file does, the pool cap (the disk all of AI space may hold), the "
    "private-volume cap (the largest private volume one qube may ask for) and an empty project "
    "record. The services refuse the hub until it has run. Later changes to the caps go "
    "through Edit settings.")

SETTINGS_INTRO = (
    "Only what you change is sent (qmcp settings set). The pool cap bounds the disk all of AI "
    "space may hold, and the command refuses one below what AI space uses then. The "
    "private-volume cap bounds the private volume one qube may ask for. Birth egress is the "
    "network every qube the hub makes from a template is born on (the hub's own network is "
    "never used); with none, such a create is refused unless it asks for no network. "
    "Keep-days is how long a rotated audit log is kept before the hourly timer removes it, by "
    "its age, never its size; off keeps every one. The "
    "hub is fixed at install, and the name prefix is "
    f"/etc/qmcp/name-prefix (default {names.DEFAULT_NAME_PREFIX}), which this form does not "
    "write.")
#: The note under the Settings tab's values.
SETTINGS_NOTE = (
    "Edit settings... changes the pool cap, the private-volume cap, birth egress and how long "
    "rotated audit logs are kept (qmcp settings set). The hub is fixed at install; where the "
    "audit log is kept is /etc/qmcp/audit-mode, which this form does not write. A gateway is enrolled by its "
    f"{core.USE_TAG} tag, which you set in dom0; the Gateways tab lists them.")


def egress_choices(current, gw_rows, fleet_rows=()) -> list:
    """(id, text) for the birth-egress field: unchanged first, then none,
    which unsets it, then the enrolled gateways, the only qubes the command
    takes, but one whose `list` row in `fleet_rows` is held for review, which
    it refuses. The services use the file only while it names an enrolled one."""
    have = enrolled(gw_rows)
    now = current or "not set"
    if current and current not in have:
        now += ", which is not enrolled, so the services do not use it"
    return ([("unchanged", f"unchanged: {now}"),
             ("none", "none: not set; the hub's creates from a template are refused unless offline")]
            + [(n, network_text(n, gw_rows)) for n in have if not held_row(n, fleet_rows)])


def in_use_text(used) -> str:
    """The disk AI space uses, beside the pool cap in the settings form."""
    if isinstance(used, int) and not isinstance(used, bool):
        return f"AI space uses {size(used)}, as last read"
    return "what AI space uses could not be read; the command reads it again when it runs"
