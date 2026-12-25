"""`qmcp` — the operator's command, in qmcp-mgmt.

    qmcp check [--json]            is the fleet sound? (exit 0 GREEN, 1 FAILED, 3 INCOMPLETE)
    qmcp list [--all] [--json]     AI space: state, class, template, network, slot
    qmcp setup --pool-cap S --private-cap S   once, in a fresh qmcp-mgmt: hub file, caps, records
    qmcp settings [--json]         the operator files and the disk AI space uses
    qmcp settings set ...          change the pool cap, the private cap or birth egress
    qmcp restored list|accept|reject   qubes back from a backup or a copy, held for review
    qmcp manage|guard|revoke QUBE  role actions
    qmcp gateway list [--json]     the enrolled gateways (qmcp-use on a qube that provides network)
    qmcp project ...               projects: list, show, create, edit, lead, firewall, dump,
                                   move, delete
    qmcp gate [--json]             hold the qubes back from a backup or a copy (the restore check)
    qmcp proposal ...              the hub's proposals: list, show, accept, reject
    qmcp audit tail [N]|rotate|status   the record of state changes
    qmcp version

The operator's window, `qmcp-gui`, runs these same commands, as you.

It runs in qmcp-mgmt, as the operator's user, with the authority the policy
gives qmcp-mgmt. The project commands that change anything write
/etc/qmcp/projects.json, or take the records' lock.

A command the operator runs that changes something leaves one line on the
audit log, as caller "operator": the command, the names it acts on and its
options, a quota only as "set". Reads, plans and dry runs leave none, nor does
a command the argument parser refuses, or one refused for its arguments before it ran
(restored names what is missing); one its own checks refuse
leaves a line with ok false. `restored accept --all` leaves one line per qube
it accepted. What a timer runs (the restore check) records only what it
changed: one line per qube held, under its own caller; so does
the hourly rotation (`qmcp audit rotate --auto`): its anchor when it rotated,
one line when it removed files, none when it did neither.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from qmcp import audit, core, fleet, opfiles, projects, proposals, restored

EXIT = {"GREEN": 0, "FAILED": 1, "INCOMPLETE": 3}


def _app():
    return core.admin_app()


def _version() -> str:
    try:
        with open(os.path.join(fleet.LIB_DIR, "VERSION"), encoding="utf-8") as fh:
            return fh.read().strip()
    except (OSError, UnicodeDecodeError):
        return "unknown"


def cmd_check(args) -> int:
    try:
        findings = fleet.check(_app())
    except Exception as e:
        # The check never ran (qubesd unreachable, an item that raised): that
        # is INCOMPLETE, never FAILED, which would say the fleet is at fault.
        why = f"the check could not run ({type(e).__name__})"
        if args.json:
            print(json.dumps({"result": "INCOMPLETE",
                              "findings": [{"status": "error", "check": "check",
                                            "detail": why}]}, indent=2))
        else:
            print(f"qmcp check: {why}", file=sys.stderr)
            print("\nqmcp check: INCOMPLETE  (INCOMPLETE is not green)")
        return EXIT["INCOMPLETE"]
    result = fleet.overall(findings)
    if args.json:
        print(json.dumps({"result": result,
                          "findings": [{"status": f.status, "check": f.check, "detail": f.detail}
                                       for f in findings]}, indent=2))
        return EXIT[result]
    for f in findings:
        print(repr(f))
    print(f"\nqmcp check: {result}" + ("  (INCOMPLETE is not green)" if result == "INCOMPLETE" else ""))
    return EXIT[result]


def cmd_list(args) -> int:
    rows = fleet.listing(_app(), everything=args.all)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    cols = ("name", "state", "klass", "template", "netvm", "power", "slot")
    widths = {c: max([len(c)] + [len(str(r[c] or "-")) for r in rows]) for c in cols}
    print("  ".join(c.upper().ljust(widths[c]) for c in cols))
    for r in rows:
        print("  ".join(str(r[c] or "-").ljust(widths[c]) for c in cols))
    return 0


def cmd_settings(args) -> int:
    if getattr(args, "what", None) == "set":
        try:
            lines = opfiles.settings_set(_app(), pool_cap=args.pool_cap,
                                         private_cap=args.private_cap,
                                         birth_egress=args.birth_egress,
                                         audit_keep_days=args.audit_keep_days)
        except opfiles.OpFilesError as e:
            # What was written before a failure is printed first, as on success.
            for line in e.written:
                print(line)
            print(f"qmcp settings set: {e}" + ("" if e.written else "; nothing was changed"),
                  file=sys.stderr)
            return 1
        except (fleet.ProjectError, RuntimeError) as e:
            # The locks (a create in progress, another command holding them):
            # taken before anything is written.
            print(f"qmcp settings set: {e}; nothing was changed", file=sys.stderr)
            return 1
        except Exception as e:
            print(f"qmcp settings set: {type(e).__name__}", file=sys.stderr)
            return 1
        for line in lines:
            print(line)
        return 0
    values = dict(fleet.settings(_app()), version=_version())
    if args.json:
        print(json.dumps(values, indent=2))
        return 0
    for key, value in values.items():
        print(f"{key}: {'-' if value is None else value}")
    return 0


def cmd_setup(args) -> int:
    try:
        lines = opfiles.setup(_app(), args.pool_cap, args.private_cap)
    except opfiles.OpFilesError as e:
        for line in e.written:
            print(line)
        print(f"qmcp setup: {e}" + ("" if e.written else "; nothing was changed"),
              file=sys.stderr)
        return 1
    except (fleet.ProjectError, RuntimeError) as e:
        print(f"qmcp setup: {e}; nothing was changed", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"qmcp setup: {type(e).__name__}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 0


def cmd_role(args) -> int:
    action = {"manage": fleet.manage, "guard": fleet.guard}.get(args.cmd)
    try:
        if args.cmd == "revoke":
            print(fleet.revoke(_app(), args.qube, shutdown=not args.no_shutdown,
                               remove=args.remove))
        else:
            print(fleet.guard(_app(), args.qube, in_ai_space_only=args.only_in_ai_space)
                  if args.cmd == "guard" else action(_app(), args.qube))
    except fleet.RoleError as e:
        print(f"qmcp {args.cmd}: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"qmcp {args.cmd}: {type(e).__name__}", file=sys.stderr)
        return 1
    return 0


def cmd_gateway(args) -> int:
    """`qmcp gateway list`: the enrolled gateways. Enrolling is the operator's
    own tag in dom0 (`qvm-tags QUBE add qmcp-use` on a qube that provides
    network); there is no registry to write."""
    try:
        rows = fleet.gateway_rows(_app())
    except Exception as e:
        print(f"qmcp gateway list: {e if str(e) else type(e).__name__}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    for r in rows:
        notes = [n for n in (
            f"upstream {r['upstream'] or 'none'}",
            "upstream ignores its firewall rules" if r["upstream_ignores_firewall"] is True
            else "whether its upstream ignores its firewall rules cannot be read"
            if r["upstream_ignores_firewall"] == fleet.UNREADABLE
            else "",
            f"NOT USABLE: {r['problem']}" if r["problem"] else "",
            f"used by {len(r['used_by'])} qube(s)",
            f"listed by {', '.join(r['projects'])}" if r["projects"] else "") if n]
        print(f"{r['name']}: {'; '.join(notes)}")
    if not rows:
        print(f"no gateway enrolled (in dom0: qvm-tags QUBE add {core.USE_TAG}, on a qube that "
              f"provides network)")
    return 0


def _lead_source(args):
    for source in ("template", "clone", "promote", "existing"):
        value = getattr(args, f"lead_{source}", None)
        if value:
            return source, value
    return None, None


def cmd_project(args) -> int:
    app = _app()
    what = args.what
    try:
        if what == "list":
            rows = fleet.project_rows(app, fleet._load_records())
            if args.json:
                print(json.dumps(rows, indent=2))
                return 0
            for r in rows:
                used = "?" if r["used"] is None else f"{r['used'] / 1024 ** 3:.1f}"
                quota = "-" if r["quota"] is None else f"{r['quota'] / 1024 ** 3:.1f}"
                kind = "  BLOCKED" if r["blocked"] else ""
                print(f"{r['slot']}  {r['label'] or '(hub)':8s}  lead={r['lead'] or '-'}  "
                      f"members={'?' if r['members'] is None else r['members']}  "
                      f"disk={used}/{quota} GiB  sink={r['dump'] or '-'}  "
                      f"model={r['model'] or r['model_qube'] or '-'}{kind}")
            return 0
        if what == "show":
            p = projects.find(fleet._load_records(), args.name)
            if p is None:
                raise fleet.ProjectError(f"no project '{args.name}'")
            print(json.dumps(dict(p.to_json(), slot=p.slot), indent=2))
            return 0
        if what == "firewall" and args.model is None and not args.rule and not args.accept_current \
                and args.model_qube is None:
            # A read: the window shows it beside the lead.
            view = fleet.lead_firewall_view(app, fleet._load_records(), args.name)
            if args.json:
                print(json.dumps(view, indent=2))
                return 0
            model = (f"model qube {view['model_qube']}" if view["model_qube"]
                     else f"model {view['model'] or '-'}")
            print(f"{view['slot']} {view['project']}: lead {view['lead'] or '-'}, {model}")
            for title, rules in (("accepted", view["accepted"]), ("live", view["live"])):
                if rules:
                    print(f"{title}:")
                    for r in rules:
                        print(f"  {r}")
                elif title == "accepted":
                    print("accepted: none on record")
                else:
                    print(f"live: {'unreadable (' + view['read_error'] + ')' if view['read_error'] else 'none'}")
            if view["model_qube"]:
                # A lead whose model is a qube has no network: no rule applies to it.
                print("the lead's model is a qube: it should have no network, and qmcp check "
                      "fails if it has one; with none, no firewall rule applies to it")
            else:
                print("same" if view["same"] else "DIFFERENT, or not both known")
            return 0
        if what == "delete" and not args.yes:
            # The plan changes nothing and reads only the records and the qube
            # list: the operator's window shows it before it asks, and so does
            # a proposal to delete.
            runs, plan = fleet.delete_plan(app, fleet._load_records(), args.name,
                                           sink_removed=args.sink_removed)
            if not runs:
                raise fleet.ProjectError(plan)
            print(f"qmcp project delete: {plan}. Re-run with --yes.")
            return 1
        if what == "create":
            source, origin = _lead_source(args)
            if source is None:
                raise fleet.ProjectError("say where the lead comes from: --lead-template, "
                                         "--lead-clone, --lead-promote or --lead-existing")
            report = fleet.create_project(app, args.name, source, origin, args.template or (),
                                          args.network or (), args.quota, args.lead_netvm,
                                          args.dump, args.lead_name, args.model,
                                          args.model_qube, lead_class=args.lead_class)
        elif what == "edit":
            report = fleet.edit_project(app, args.name, args.template, args.network, args.quota)
        elif what == "lead":
            if args.remove:
                report = fleet.remove_lead(app, args.name)
            else:
                source, origin = _lead_source(args)
                if source is None:
                    raise fleet.ProjectError("--remove, or a new lead: --lead-template, "
                                             "--lead-clone or --lead-promote")
                report = fleet.set_lead(app, args.name, source, origin, args.lead_netvm,
                                        args.keep_old, args.lead_name, args.model,
                                        args.add_old_network, args.model_qube, args.lead_class)
        elif what == "firewall":
            report = fleet.set_lead_firewall(app, args.name, args.model, args.rule or None,
                                             args.accept_current, args.model_qube)
        elif what == "dump":
            report = fleet.add_dump(app, args.name, args.sink_name)
        elif what == "move":
            report = fleet.move(app, args.name, args.target, confirm=args.yes, proxy=args.proxy)
        elif what == "delete":
            p = projects.find(fleet._load_records(), args.name)
            if (p is not None and p.slot == projects.HUB_SLOT) or \
                    (p is None and args.name not in projects.PROJECT_SLOTS):
                raise fleet.ProjectError(f"no project '{args.name}'")
            report = fleet.delete_project(app, args.name, sink_removed=args.sink_removed)
        else:
            raise fleet.ProjectError(f"unknown command {what}")
    except Exception as e:
        # A command that failed part-way says what it had already done.
        for line in getattr(e, "report", []):
            print(line)
        detail = str(e) if isinstance(e, (fleet.RoleError, RuntimeError)) else type(e).__name__
        print(f"qmcp project {what}: {detail}", file=sys.stderr)
        return 1
    for line in report:
        print(line)
    # A failed step is recorded as one; a line's text holds names, and a name
    # may hold any word.
    return 1 if getattr(report, "failed", None) else 0


def cmd_restored(args) -> int:
    if args.what == "list":
        try:
            records = projects.load()
        except projects.ProjectsUnreadable:
            records = None
            print("qmcp restored: the project records cannot be read, so no row says whether "
                  "it agrees with them", file=sys.stderr)
        rows = restored.review(_app(), records)
        if args.json:
            print(json.dumps(rows, indent=2))
            return 0
        if not rows:
            print("none waiting for review")
        for r in rows:
            if "unreadable" in r:
                print(f"{r['name']}: {r['unreadable']}")
                continue
            print(f"{r['name']}: {'held' if r['held'] else 'NOT YET HELD'}; came back as "
                  f"{r['role']}; label {r['label']}; "
                  + (f"held for its network: {r['held_for']} (accept or reject that first); "
                     if r.get("held_for") else "")
                  + ("agreement with the records not known" if r["agrees"] is None else
                     "agrees with the records" if r["agrees"] else "; ".join(r["why"])))
        return 0
    app = _app()
    if args.what == "accept" and args.all:
        if args.qube:
            raise SystemExit("qmcp restored accept: name the qubes, or give --all, not both")
        return _accept_all(app)
    elif not args.qube:
        raise SystemExit(f"qmcp restored {args.what}: name a qube"
                         + (", or give --all" if args.what == "accept" else ""))
    else:
        # accept takes the names the operator saw (the window passes the ones it showed)
        names = list(args.qube) if isinstance(args.qube, list) else [args.qube]
    rc = 0
    for name in names:
        try:
            print((restored.accept if args.what == "accept" else restored.reject)(app, name))
        except restored.ReviewError as e:
            print(f"qmcp restored {args.what}: {e}", file=sys.stderr)
            rc = 1
        except Exception as e:
            print(f"qmcp restored {args.what}: {name}: {type(e).__name__}; see qmcp "
                  f"restored list",
                  file=sys.stderr)
            rc = 1
    return rc


def _accept_all(app) -> int:
    """`qmcp restored accept --all`: one audit line per qube it acted on, each
    with its own outcome, or one naming none when nothing was held."""
    def line(qubes, ok, error=None):
        audit.audit("qmcp restored accept", "operator", {"qubes": _names(qubes), "all": True},
                    ok, error)
    try:
        rows = restored.review(app, None)
    except BaseException:
        line([], False, "exit status 1")
        raise
    names = [r["name"] for r in rows if r.get("held")]
    # A qube whose tags or label do not read may be held: never "nothing is
    # held" over it. The ones that read are accepted, and the command fails.
    unread = sorted(r["name"] for r in rows if "unreadable" in r)
    for name in unread:
        print(f"qmcp restored accept: {name} cannot be read now, so whether it is held is not "
              f"known; it was not accepted (qmcp restored list)", file=sys.stderr)
    if unread:
        line(unread, False, "cannot be read")
    if not names:
        if unread:
            return 1
        print("nothing is held")
        line([], True)
        return 0
    rc = 1 if unread else 0
    for name in names:
        try:
            print(restored.accept(app, name))
            line([name], True)
        except restored.ReviewError as e:
            print(f"qmcp restored accept: {e}", file=sys.stderr)
            line([name], False, "exit status 1")
            rc = 1
        except Exception as e:
            print(f"qmcp restored accept: {name}: {type(e).__name__}; see qmcp restored list",
                  file=sys.stderr)
            line([name], False, "exit status 1")
            rc = 1
        except BaseException:
            line([name], False, "exit status 1")
            raise
    return rc


def cmd_gate(args) -> int:
    """What qmcp-pass.timer runs: the lock sweep, then the restore check
    (hold every qube back from a backup or a copy for review). What it did
    goes to standard error; with --json, the restore check as one object on
    standard output. Exit 0 when the pass completed, 3 when the restore check
    could not run, a create held its lock (so qubes wearing only creation tags
    wait), or a hold or a read in it failed."""
    held = None
    # The lock files of names that are gone (a disposable qubesd removed after
    # a kill, a qube or a lead removed by hand): the qube locks and turnstiles,
    # and a gone caller's call slots and acting locks, never its counter.
    # Best-effort, and never the pass's verdict.
    core.sweep_qube_locks(_app())
    try:
        held = restored.hold(_app())
        restored.notify(held)
    except Exception as e:
        print(f"qmcp gate: the restore check could not run ({type(e).__name__})", file=sys.stderr)
    if held is not None:
        for name in held.held:
            print(f"{name}: held for review (it came back from a backup or a copy)",
                  file=sys.stderr)
        for name in held.let_go:
            print(f"{name}: a disposable in qmcp's sight only by the {core.BIRTH_TAG} its template "
                  f"passed on; let go", file=sys.stderr)
        for name, err in held.let_go_failed:
            print(f"{name}: a disposable in qmcp's sight only by the {core.BIRTH_TAG} its template "
                  f"passed on, NOT let go ({err}); tried again next run", file=sys.stderr)
        for name, up in held.clients:
            print(f"{name}: held, because its network {up} is held: qubesd starts a qube's "
                  f"network first (accepting {up} lets it go, unless it waits for review itself)",
                  file=sys.stderr)
        for name, err in held.failed:
            print(f"{name}: NOT held ({err}); tried again next run", file=sys.stderr)
        for name in held.gone:
            print(f"{name}: removed by a call that was already running when it was to be held",
                  file=sys.stderr)
        for name in held.unsettled:
            print(f"{name}: held, while a call kept its lock past the wait, so that call may "
                  f"have finished after the hold (qmcp restored shows the qube)", file=sys.stderr)
        if not held.judged:
            print("qmcp gate: a create held the lock past the wait: every qube that routes was "
                  "judged and held all the same; qubes wearing only the creation tags wait for "
                  "the next run", file=sys.stderr)
    if args.json:
        print(json.dumps(None if held is None else {
            "judged": held.judged, "held": list(held.held),
            "failed": [[n, str(e)] for n, e in held.failed], "unread": list(held.unread),
            "gone": list(held.gone), "unsettled": list(held.unsettled),
            "clients": [[n, up] for n, up in held.clients], "let_go": list(held.let_go),
            "let_go_failed": [[n, str(e)] for n, e in held.let_go_failed]}, indent=2))
    unjudged = held is None or not held.judged or bool(held.failed or held.unread
                                                         or held.unsettled or held.let_go_failed)
    return 3 if unjudged else 0


def cmd_proposal(args) -> int:
    what = args.what
    try:
        if what == "list":
            rows = proposals.listing()
            if args.json:
                print(json.dumps(rows, indent=2))
                return 0
            for r in rows:
                print(f"{r['id']:>4}  {r['state']:<10}  {r['type'] or '?':<14}  "
                      f"{r['subject'] or '-':<8}  {r['title'] or r['problem']}")
            return 0
        if what == "show":
            doc = proposals.show(_app(), args.id)
            if args.json:
                print(json.dumps(doc, indent=2))
                return 0
            for key in proposals.SHOW_FIELDS:
                value = doc[key]
                if key == "second_tick":
                    value = "; ".join(value) if value else "not needed"
                elif key == "tick" and value:
                    value = f"{value}  (accept with --yes {value})"
                elif isinstance(value, (dict, list)):
                    value = json.dumps(value, sort_keys=True)
                print(f"{key}: {'-' if value is None else value}")
            return 0
        if what == "accept":
            ok, report = proposals.accept(_app(), args.id, args.sha256, tick=args.yes)
            for line in report:
                print(line)
            print(f"proposal {args.id}: {'accepted' if ok else 'failed'}")
            return 0 if ok else 1
        closed = proposals.reject(args.id)
        print(f"proposal {args.id}: {closed}")
        return 0
    except proposals.Refused as e:
        for line in getattr(e, "report", []):
            print(line)
        print(f"qmcp proposal {what}: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"qmcp proposal {what}: cannot read or write {proposals.PROPOSALS_DIR} "
              f"({e.strerror or type(e).__name__})", file=sys.stderr)
        return 1
    except Exception as e:
        # qubesd unreachable while reading the fleet, say: the class only.
        print(f"qmcp proposal {what}: {type(e).__name__}", file=sys.stderr)
        return 1


def _add_lead_options(p) -> None:
    p.add_argument("--lead-template", metavar="TEMPLATE", help="a fresh lead from this TemplateVM")
    p.add_argument("--lead-class", choices=fleet.LEAD_CLASSES, default="appvm",
                   help="with --lead-template: standalone makes the lead a StandaloneVM with its "
                        "own copy of the template's root, so what is installed in it survives a "
                        "restart (default: appvm)")
    p.add_argument("--lead-clone", metavar="QUBE",
                   help="a fresh lead cloned from one of the hub's AppVMs or StandaloneVMs")
    p.add_argument("--lead-promote", metavar="QUBE",
                   help="make one of the hub's AppVMs or StandaloneVMs the lead, in place")
    p.add_argument("--lead-netvm", metavar="QUBE|none", help="the lead's network (a fresh lead is born on it)")
    p.add_argument("--lead-name", metavar="NAME", help="a fresh lead's name (default: <prefix><label>-lead)")
    p.add_argument("--model", metavar="HOST:PORT",
                   help="the lead's model endpoint: qmcp-mgmt writes its firewall to allow that "
                        "endpoint, and DNS when it is a host name, nothing else (needed for a "
                        "lead with a network, unless the project already has one)")
    p.add_argument("--model-qube", metavar="QUBE|none",
                   help="instead of --model, the project's self-hosted model qube, which the "
                        "lead reaches on port 11434: the lead then has no network, and the qube "
                        "leaves p00, loses its network, is guarded and, unless it is already a "
                        "guarded model qube, is killed if it runs; none takes the project's "
                        "model qube away")


def cmd_audit(args) -> int:
    if args.what == "rotate":
        if args.auto:
            # The timer's run: it writes its own lines, and only for what it did.
            lines, ok = audit.auto_rotate()
            for line in lines:
                print(line, flush=True)
            return 0 if ok else 1
        # The install's own log, wherever it is: on disk, or its RAM log. In
        # mode none there is none; a mode that does not read could be either.
        mode, problem = audit.install_mode()
        path = args.path
        if path is None:
            if problem or mode == "none":
                print("qmcp audit rotate: "
                      + ("the install's audit mode cannot be read" if problem
                         else "the install keeps no audit log (mode none)")
                      + "; nothing was rotated", file=sys.stderr)
                return 1
            path = audit.install_log()
            if mode == "ram":
                audit._ram_dir_ready()
        try:
            aside = audit.rotate(path)
        except OSError as e:
            # The log is left as it was: the new one is renamed in last.
            print(f"qmcp audit rotate: not rotated: {e.strerror or type(e).__name__}; "
                  f"the log's content is unchanged", file=sys.stderr)
            return 1
        print(f"rotated: the old log is now {aside}")
        return 0
    if args.what == "status":
        return _audit_status(args)
    # The live log is the install's: the log on disk, its RAM log, or none.
    path = args.path if args.path is not None else audit.install_log()
    if path is None:
        return 0                        # install mode none: no line is kept
    if args.caller is not None and not (0 < len(args.caller) <= 64 and args.caller.isprintable()
                                        and " " not in args.caller):
        print("qmcp audit tail: --caller wants a caller's name", file=sys.stderr)
        return 2
    try:
        records = audit.tail(args.n, path, caller=args.caller)
    except OSError as e:
        print(f"qmcp audit tail: cannot read the log ({e.strerror or type(e).__name__})",
              file=sys.stderr)
        return 1
    for rec in records:
        print(json.dumps(rec, sort_keys=True))
    return 0


def _audit_status(args) -> int:
    """The window's gauge: the log, the rotated files, the RAM log, the
    free space and each principal's budget today. A read as the
    operator's own user."""
    try:
        records = projects.load()
        principals = 1 + sum(1 for p in records.values() if p.lead)
    except projects.ProjectsUnreadable:
        principals = None
    doc = audit.status(os.path.join(str(core.RUN_DIR), "calls"), principals)
    if args.json:
        print(json.dumps(doc, indent=2))
        return 0
    mib = lambda n: "?" if n is None else f"{n / 1024 ** 2:.1f} MiB"  # noqa: E731
    print(f"mode: {doc['mode'] or 'unreadable (lines go to RAM)'}")
    print(f"keep rotated logs: {doc['keep_days'] if doc['keep_days'] is not None else 'unreadable (nothing removed)'}")
    print(f"log: {doc['log']} {mib(doc['log_bytes'])}")
    for r in doc["rotated"]:
        print(f"rotated: {r['name']} {mib(r['bytes'])}")
    for r in doc["ram"]:
        print(f"ram log: {r['name']} {mib(r['bytes'])}")
    print(f"free: {mib(doc['free_bytes'])}")
    for b in doc["budgets"]:
        print(f"budget: {b['caller']} {'?' if b['lines_today'] is None else b['lines_today']}"
              f"/{b['budget']} lines today")
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Every command and option. The operator's window is tested against this
    parser: a command or option it neither offers nor exempts fails its suite."""
    ap = argparse.ArgumentParser(prog="qmcp", description="qubes-mcp operator command (in qmcp-mgmt)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check", help="verify the fleet and the install")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("list", help="list AI space")
    p.add_argument("--json", action="store_true")
    p.add_argument("--all", action="store_true", help="also every other qube qmcp-mgmt can see (its "
                   f"scope and the qubes tagged {core.USE_TAG})")
    p = sub.add_parser("setup", help="set up a fresh qmcp-mgmt, once: the hub file, the two "
                                    "caps and an empty project record")
    p.add_argument("--pool-cap", metavar="SIZE", required=True,
                   help="the disk all of AI space may hold, e.g. 200G")
    p.add_argument("--private-cap", metavar="SIZE", required=True,
                   help="the largest private volume one qube may ask for, e.g. 20G")
    p = sub.add_parser("settings", help="the operator files and the disk AI space uses")
    p.add_argument("--json", action="store_true")
    ssub = p.add_subparsers(dest="what")
    q = ssub.add_parser("set", help="change the pool cap, the private-volume cap, birth "
                                    "egress or how long rotated audit logs are kept")
    q.add_argument("--pool-cap", metavar="SIZE", help="the disk all of AI space may hold, e.g. 200G")
    q.add_argument("--private-cap", metavar="SIZE", help="the largest private volume one qube "
                                                         "may ask for, e.g. 20G")
    q.add_argument("--birth-egress", metavar="QUBE|none",
                   help="where every qube the hub makes from a TemplateVM goes online (an "
                        "enrolled gateway); none: such a create needs netvm null")
    q.add_argument("--audit-keep-days", metavar="DAYS|off",
                   help="how long a rotated audit log is kept before the hourly timer removes "
                        "it, judged by its age, never its size (default 90), or off: never")
    p = sub.add_parser("restored", help="qubes back from a backup or a copy, held for review")
    rsub = p.add_subparsers(dest="what", required=True)
    q = rsub.add_parser("list", help="every badged qube whose label is not its own, and every "
                                     "held one, with what it came back as")
    q.add_argument("--json", action="store_true")
    q = rsub.add_parser("accept", help="label each and lift the hold; its badges stay")
    q.add_argument("qube", nargs="*", help="the qubes you reviewed")
    q.add_argument("--all", action="store_true",
                   help="every qube held when it runs, typed by hand")
    q = rsub.add_parser("reject", help=f"take every qmcp badge but {core.GUARDED} off; the qube "
                                       "stays")
    q.add_argument("qube")
    for name, text in (("manage", "make a qube in qmcp's scope managed (the hub may operate "
                                  "it); a qube outside it joins after `qvm-tags QUBE add "
                                  f"{core.ADOPT_TAG}` in dom0"),
                       ("guard", "make a qube guarded (reference only); a managed model qube "
                                 "is killed if it runs"),
                       ("revoke", "take a qube out of AI space and kill it if it runs")):
        p = sub.add_parser(name, help=text)
        p.add_argument("qube")
        if name == "revoke":
            p.add_argument("--no-shutdown", action="store_true",
                           help="leave it running")
            p.add_argument("--remove", action="store_true",
                           help="then remove it, with its storage (it is killed first); refuses "
                                "a qube outside AI space, a guarded or model qube, one a project "
                                "lists, and one other qubes in AI space use (one Qubes refuses "
                                "to remove is revoked, and the command says so)")
        if name == "guard":
            p.add_argument("--only-in-ai-space", action="store_true",
                           help="refuse a qube outside AI space (one in qmcp's scope that "
                                "has left it) instead of adding it, guarded (the window "
                                "always sends it)")
    p = sub.add_parser("gateway", help="the networks AI space may use")
    gsub = p.add_subparsers(dest="what", required=True)
    q = gsub.add_parser("list", help=f"every enrolled gateway ({core.USE_TAG} on a qube that provides "
                                     "network), and whether it is still usable")
    q.add_argument("--json", action="store_true")
    p = sub.add_parser("project", help="projects: a lead and its workers in one of 15 slots")
    psub = p.add_subparsers(dest="what", required=True)
    q = psub.add_parser("list", help="every slot in use")
    q.add_argument("--json", action="store_true")
    q = psub.add_parser("show", help="one project's record")
    q.add_argument("name", help="label or slot")
    q = psub.add_parser("create", help="a new project")
    q.add_argument("name", metavar="LABEL", help="1-8 lowercase letters or digits")
    _add_lead_options(q)
    q.add_argument("--lead-existing", metavar="QUBE",
                   help=f"re-enter a project whose lead already wears {projects.LEAD} and one slot's "
                        "lead badge, with no record (a 1.x project after the migration): the "
                        "slot is the one its badge names, and its members, and with --dump its "
                        "sink, are taken as they are")
    q.add_argument("--template", action="append", metavar="TEMPLATE",
                   help="an approved template besides the lead's (repeatable)")
    q.add_argument("--network", action="append", metavar="QUBE|none", required=True,
                   help="a worker network, the first is the default (repeatable)")
    q.add_argument("--quota", required=True, help="the workers' disk quota, e.g. 40G")
    q.add_argument("--dump", action="store_true", help="also create the project's dump sink")
    q = psub.add_parser("edit", help="replace templates or networks, or change the quota")
    q.add_argument("name", help="label or slot")
    q.add_argument("--template", action="append", metavar="TEMPLATE")
    q.add_argument("--network", action="append", metavar="QUBE|none")
    q.add_argument("--quota")
    q = psub.add_parser("lead", help="remove or change a project's lead")
    q.add_argument("name", help="label or slot")
    q.add_argument("--remove", action="store_true", help="remove the lead; the project and its workers stay")
    _add_lead_options(q)
    q.add_argument("--keep-old", action="store_true", help="keep the old lead as a worker of the project")
    q.add_argument("--add-old-network", action="store_true",
                   help="with --keep-old: add the old lead's network to the worker networks; "
                        "without it, an old lead on an unlisted network loses its network")
    q = psub.add_parser("firewall", help="a lead's firewall: show it, or change it")
    q.add_argument("name", help="label or slot")
    q.add_argument("--json", action="store_true")
    q.add_argument("--model", metavar="HOST:PORT",
                   help="a new model endpoint for a lead with a network; its firewall becomes "
                        "that endpoint, and DNS when it is a host name, nothing else")
    q.add_argument("--model-qube", metavar="QUBE|none",
                   help="the project's self-hosted model qube (the lead loses its network, and "
                        "the qube leaves p00, loses its network, is guarded and, unless it is "
                        "already a guarded model qube, is killed if it runs), or none (the "
                        "project's model qube is taken away; nothing else changes)")
    q.add_argument("--rule", action="append", metavar="RULE",
                   help="set exactly these rules, in qubesd's format, e.g. "
                        "'action=accept proto=tcp dsthost=example.com dstports=443' (repeatable)")
    q.add_argument("--accept-current", action="store_true",
                   help="record the lead's current rules as accepted, if they are in qmcp's rule "
                        "format (no comment or expire, at most 32); the qube does not change")
    q = psub.add_parser("dump", help="create a dump sink for a project or p00")
    q.add_argument("name", help="label, slot, or p00")
    q.add_argument("--name", dest="sink_name", metavar="NAME")
    q = psub.add_parser("move", help="move an AppVM or a StandaloneVM into p00, a project, or no "
                                     "slot")
    q.add_argument("name", metavar="QUBE")
    q.add_argument("target", help="p00, a project's label or slot, or none")
    q.add_argument("--yes", action="store_true",
                   help="confirm moving a qube out of one slot into another")
    q.add_argument("--proxy", action="store_true",
                   help="make it the slot's project proxy: it provides network to that slot's "
                        "members only, and AI manages it")
    q = psub.add_parser("delete", help="remove a project's lead and members, keep its sink "
                                         "(without --yes, the plan only)")
    q.add_argument("name", help="label or slot; a slot with no record finishes a delete")
    q.add_argument("--yes", action="store_true")
    q.add_argument("--sink-removed", action="store_true",
                   help="the recorded dump sink was removed (in dom0): forget it")
    p = sub.add_parser("gate", help="hold the qubes back from a backup or a copy for review "
                                    "(the restore check)")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("proposal", help="the hub's proposals: what it asks you to do")
    psub = p.add_subparsers(dest="what", required=True)
    q = psub.add_parser("list", help="every proposal, newest first")
    q.add_argument("--json", action="store_true")
    q = psub.add_parser("show", help="one proposal: what accepting it does now, and why it needs "
                                     "the second tick if it does")
    q.add_argument("id", type=int)
    q.add_argument("--json", action="store_true")
    q = psub.add_parser("accept", help="run a proposal's command as you")
    q.add_argument("id", type=int)
    q.add_argument("--sha256", required=True, metavar="FINGERPRINT",
                   help="the fingerprint `show` gave: a stored file that differs is refused")
    q.add_argument("--yes", metavar="TICK",
                   help="the second tick, for a proposal `show` says needs one: the tick `show` "
                        "gave, which names the reasons it answers")
    q = psub.add_parser("reject", help="close a proposal without running it")
    q.add_argument("id", type=int)
    p = sub.add_parser("audit", help="the audit log")
    p.add_argument("what", choices=("tail", "rotate", "status"))
    p.add_argument("n", nargs="?", type=int, default=20)
    p.add_argument("--path", default=None,
                   help="with tail: read this log (a rotated one, say) instead of the live one")
    p.add_argument("--caller", default=None, metavar="CALLER",
                   help="with tail: only this caller's lines (operator, gate, rotate, "
                        "the hub or a lead), the last n of them")
    p.add_argument("--auto", action="store_true",
                   help="with rotate: what the hourly timer runs: rotate when the log's first "
                        "line is from an earlier UTC day or it is past 32 MiB, then remove "
                        "rotated logs older than the keep-days setting")
    p.add_argument("--json", action="store_true", help="with status")
    sub.add_parser("version")
    return ap


def _names(values) -> list:
    """The first 32 names, and past them one last entry saying how many more
    there were (no name holds a space, so it reads as no name)."""
    values = list(values or ())
    out = [str(v)[:128] for v in values[:32]]
    if len(values) > 32:
        out.append(f"and {len(values) - 32} more")
    return out


def operator_line(args):
    """(command, summary) for the audit line a command leaves, or None for one
    that changes nothing: a read, a plan, a dry run. The summary holds the
    names it acts on and its options; a quota only as "set". Accept
    and reject write their own line, with the proposal's fingerprint; a
    rotation writes the first line of the new log itself."""
    c = args.cmd
    if c == "setup":
        return "qmcp setup", {"pool_cap": "set", "private_cap": "set"}
    if c == "settings":
        if getattr(args, "what", None) != "set":
            return None
        summary = {"pool_cap": None if args.pool_cap is None else "set",
                   "private_cap": None if args.private_cap is None else "set",
                   "birth_egress": None if args.birth_egress is None
                   else str(args.birth_egress)[:128]}
        # Only when given, so the line of an ordinary settings change keeps its shape.
        if args.audit_keep_days is not None:
            summary["audit_keep_days"] = str(args.audit_keep_days)[:16]
        return "qmcp settings set", summary
    if c == "restored":
        if args.what == "list":
            return None
        if getattr(args, "all", False) and not args.qube:
            # `cmd_restored` writes one line per qube it acted on: which ones
            # is known only once it has read the fleet.
            return None
        qubes = args.qube if isinstance(args.qube, list) else ([] if args.qube is None
                                                               else [args.qube])
        return f"qmcp restored {args.what}", {"qubes": _names(qubes),
                                              "all": bool(getattr(args, "all", False))}
    if c in ("manage", "guard", "revoke"):
        summary = {"qube": str(args.qube)[:128]}
        if c == "revoke":
            summary["no_shutdown"] = bool(args.no_shutdown)
            if args.remove:
                summary["remove"] = True
        if c == "guard" and args.only_in_ai_space:
            summary["only_in_ai_space"] = True
        return f"qmcp {c}", summary
    if c != "project" or args.what in ("list", "show") or \
            (args.what == "delete" and not args.yes) or \
            (args.what == "firewall" and args.model is None and not args.rule
             and not args.accept_current and args.model_qube is None):
        return None
    w = args.what
    summary = {"project": str(args.name)[:128] if args.name is not None else None}
    if w in ("create", "lead"):
        source, origin = _lead_source(args)
        if source:
            summary[f"lead_{source}"] = str(origin)[:128]
        for key in ("lead_netvm", "lead_name", "model", "model_qube"):
            if getattr(args, key) is not None:
                summary[key] = str(getattr(args, key))[:128]
        # Only when not the default, so the line of an ordinary create keeps its shape.
        if args.lead_class != "appvm":
            summary["lead_class"] = args.lead_class
    if w == "create":
        summary.update({"templates": _names(args.template), "networks": _names(args.network),
                        "dump": bool(args.dump)})
        if args.quota is not None:
            summary["quota"] = "set"
    elif w == "edit":
        if args.template is not None:
            summary["templates"] = _names(args.template)
        if args.network is not None:
            summary["networks"] = _names(args.network)
        if args.quota is not None:
            summary["quota"] = "set"
    elif w == "lead":
        summary.update({"remove": bool(args.remove), "keep_old": bool(args.keep_old),
                        "add_old_network": bool(args.add_old_network)})
    elif w == "firewall":
        summary.update({"model": None if args.model is None else str(args.model)[:128],
                        "model_qube": None if args.model_qube is None else str(args.model_qube)[:128],
                        "rules": len(args.rule or ()), "accept_current": bool(args.accept_current)})
    elif w == "dump":
        summary["name"] = None if args.sink_name is None else str(args.sink_name)[:128]
    elif w == "move":
        summary = {"qube": str(args.name)[:128], "target": str(args.target)[:128],
                   "yes": bool(args.yes)}
        if args.proxy:
            summary["proxy"] = True
    return f"qmcp project {w}", summary


def _record(line, rc: int) -> None:
    command, summary = line
    audit.audit(command, "operator", summary, rc == 0, None if rc == 0 else f"exit status {rc}")


class _Unread:
    """A text stream nobody reads any more (the window that ran the command
    closed): the report goes nowhere, and the command still ends as it ran,
    so its audit line says what it did rather than that a print failed."""

    def __init__(self, stream):
        self._stream, self.lost = stream, False

    def write(self, text):
        if not self.lost:
            try:
                return self._stream.write(text)
            except (BrokenPipeError, ValueError):
                self._gone()
        return len(text)

    def flush(self):
        if not self.lost:
            try:
                self._stream.flush()
            except (BrokenPipeError, ValueError):
                self._gone()

    def _gone(self):
        # Python flushes stdout again at exit; point the descriptor at
        # /dev/null so that flush finds a reader too.
        self.lost = True
        try:
            fd = os.open(os.devnull, os.O_WRONLY)
            os.dup2(fd, self._stream.fileno())
            os.close(fd)
        except Exception:
            pass

    def __getattr__(self, name):
        return getattr(self._stream, name)


def main(argv=None) -> int:
    if os.geteuid() == 0:
        # Everything of qmcp's runs as qmcp-mgmt's one user; a file root made
        # here would lock the services out of it (a lock, a record).
        print("qmcp: run it as your own user in qmcp-mgmt, never as root", file=sys.stderr)
        return 1
    saved = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = _Unread(sys.stdout), _Unread(sys.stderr)
    try:
        return _main(argv)
    finally:
        # Flushed through the wrapper, so a report still buffered for a reader
        # that is gone ends here, not in the interpreter's exit flush (exit 120).
        for stream in (sys.stdout, sys.stderr):
            stream.flush()
        sys.stdout, sys.stderr = saved


def _main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "version":
        print(_version())
        return 0
    handler = {"check": cmd_check, "list": cmd_list, "settings": cmd_settings,
               "setup": cmd_setup,
               "manage": cmd_role, "guard": cmd_role, "revoke": cmd_role,
               "gateway": cmd_gateway, "project": cmd_project, "proposal": cmd_proposal,
               "audit": cmd_audit, "gate": cmd_gate,
               "restored": cmd_restored}[args.cmd]
    line = operator_line(args)
    if line is None:
        return handler(args)
    try:
        rc = handler(args)
    except SystemExit:
        raise                   # refused before it ran
    except BaseException:
        _record(line, 1)
        raise
    _record(line, rc)
    return rc


if __name__ == "__main__":
    sys.exit(main())
