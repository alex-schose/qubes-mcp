"""qmcp.fleet — the operator's side: `check`, role actions, projects, listing.

This runs in qmcp-mgmt as the operator, with the Admin API authority the
policy gives qmcp-mgmt, and never on behalf of an AI caller. Badges change
only through these role actions, so each one refuses a change that would
break an invariant `check` asserts. The project commands also write the
project records, under their lock.

`check` reports one of three overall results, and INCOMPLETE is not green:
  GREEN       every check ran and none failed (warnings allowed)
  FAILED      at least one check failed
  INCOMPLETE  a check could not run, so the fleet is unproven
"""
from __future__ import annotations

import os
import stat
import time

from qmcp import (audit, birth, budget, core, firewall, gateways, names, policyread,
                  projects, proposals, restored)

LIB_DIR = "/usr/lib/qmcp"
RPC_DIR = "/etc/qubes-rpc"
# Qubes' own custom-persist service, which dom0 turns on for qmcp-mgmt: with it,
# a start runs nothing from /rw/config and keeps only the binds the template
# names, so neither /home nor /usr/local persists. The flag file is how the qube
# sees the service; /rw/config is where code left for the next start would sit.
PERSIST_FLAG = "/run/qubes-service/custom-persist"
RW_CONFIG = "/rw/config"


class Finding:
    __slots__ = ("status", "check", "detail")

    def __init__(self, status: str, check: str, detail: str = "") -> None:
        assert status in ("pass", "warn", "fail", "error")
        self.status, self.check, self.detail = status, check, detail

    def __repr__(self) -> str:
        return f"{self.status.upper():5s} {self.check}: {self.detail}"


def overall(findings) -> str:
    """GREEN / FAILED / INCOMPLETE. An empty list is INCOMPLETE: "all zero
    checks passed" is exactly what a crashed run looks like."""
    statuses = {f.status for f in findings}
    if not findings or "error" in statuses:
        return "INCOMPLETE" if "fail" not in statuses else "FAILED"
    return "FAILED" if "fail" in statuses else "GREEN"


def _tags(vm) -> set:
    return core.tags_of(vm)


def _birth_egress_setting():
    """The birth egress as `qmcp settings` shows it: the name, None when none
    is set, `<unreadable>` for a file that exists and does not read (the
    services then refuse every hub spawn from a TemplateVM)."""
    try:
        return birth.read_birth_egress() or None
    except OSError:
        return UNREADABLE


def _safe(fn, default=None):
    try:
        return fn()
    except Exception:
        return default


# ------------------------------------------------------------------ check

def check(app, lib_dir: str | None = None, rpc_dir: str | None = None,
          policy_run=None) -> list:
    """`qmcp check`'s findings. `policy_run` is the qrexec client the policy
    items ask dom0 through (`policyread`); the tests pass an offline one."""
    run = policyread._run if policy_run is None else policy_run
    lib_dir = LIB_DIR if lib_dir is None else lib_dir
    rpc_dir = RPC_DIR if rpc_dir is None else rpc_dir
    out: list = []
    add = lambda *a: out.append(Finding(*a))  # noqa: E731

    try:
        vms = list(app.domains)
    except Exception as e:
        return [Finding("error", "fleet", f"cannot list qubes ({type(e).__name__})")]
    by_name = {vm.name: vm for vm in vms}
    # Every qube's tags, read once: the items below that judge tags judge these
    # reads. A qube whose tags cannot be read is reported here and skipped by
    # those items, never judged as a qube with none. One qubesd says is gone
    # (removed since the list was read) is skipped: it holds nothing.
    tags_by, unread = {}, []
    for vm in vms:
        try:
            tags_by[vm.name] = _tags(vm)
        except core.Gone:
            pass
        except core.Unreadable:
            unread.append(vm.name)
    if unread:
        add("error", "qube tags", f"cannot read the tags of: {', '.join(sorted(unread))}; the "
                                  f"items that judge tags skip them")
    vms = [vm for vm in vms if vm.name in tags_by]

    def judged(item, offenders, cannot, fail_text, pass_text, level="fail"):
        """An item's finding: its offenders, with what it could not read noted;
        what it could not read alone is an error, never a pass."""
        note = f"; cannot read {', '.join(sorted(cannot))}" if cannot else ""
        if offenders:
            add(level, item, fail_text + note)
        elif cannot:
            add("error", item, note[2:])
        else:
            add("pass", item, pass_text)

    def T(vm) -> set:
        return tags_by[vm.name]

    # 1. the hub
    hub = core.read_hub()
    if hub is None:
        # Another name grants it nothing (read_hub takes only names.HUB) and
        # refuses the real hub every call; setup writes the file again.
        word = core.read_hub_word()
        add("fail", "hub", (f"{core.HUB_PATH} names '{word}', but this instance's policy file "
                            f"names the hub '{names.HUB}'" if word else
                            f"{core.HUB_PATH} missing or malformed")
            + ": run qmcp setup --pool-cap SIZE --private-cap SIZE, which writes it")
    elif hub not in by_name:
        # qmcp-mgmt sees only its scope and qmcp-use: a hub it cannot see is
        # outside AI space, as it must be (whether it exists is dom0's to say).
        add("pass", "hub", f"hub is '{hub}', outside qmcp-mgmt's sight and so outside AI space")
    elif hub not in tags_by:
        add("error", "hub", f"cannot read the tags of the hub '{hub}'")
    else:
        bad = {t for t in tags_by[hub] if birth.controlled(t)}
        if bad:
            add("fail", "hub", f"hub '{hub}' carries AI-space badges {sorted(bad)}; "
                               f"remove them with: qvm-tags {hub} del <tag>")
        else:
            add("pass", "hub", f"hub is '{hub}', outside AI space")

    # 3. gateways are always guarded: the policy cannot see provides_network.
    # A qube wearing `qmcp-proxy` is no gateway (`core.is_gateway`); the
    # project-proxies item judges it.
    loose, role_unread = [], []
    for vm in vms:
        if core.UMBRELLA not in T(vm) or core.GUARDED in T(vm):
            continue
        try:
            if core.is_gateway(vm):
                loose.append(vm.name)
        except core.Unreadable:
            role_unread.append(f"whether {vm.name} provides network")
    judged("gateways guarded", loose, role_unread,
           f"gateway(s) without {core.GUARDED}: {', '.join(sorted(loose))} (qmcp guard <qube>)",
           "every gateway in AI space is guarded")

    # 3b. the enrolled gateways (`qmcp-use` on a qube that provides network):
    # each one still a gateway AI space may use, and every network an AI qube
    # is on, enrolled. A qube's own firewall rules are carried out by the qube
    # above it, so that qube must be one the operator chose. Whether a qube is
    # enrolled that cannot be read fails the item: no network is then usable.
    try:
        registry = gateways.load(app)
    except gateways.GatewaysUnreadable as e:
        registry = None
        add("fail", "enrolled gateways", f"{e}: whether a qube is an enrolled gateway cannot be "
                                         f"read, so no network is usable")
    if registry is not None:
        bad, gw_unread = [], []
        for name in sorted(registry):
            if name in unread:
                continue                    # its tags: the "qube tags" error names it
            try:
                why = _gateway_refusal(by_name, name, hub)
            except core.Unreadable as e:
                gw_unread.append(str(e).removeprefix("cannot read "))
                continue
            if why:
                bad.append(f"{name} ({why})")
        judged("enrolled gateways", bad, gw_unread, f"enrolled but not usable: {'; '.join(bad)}",
               f"{len(registry)} gateway(s) enrolled" if registry
               else f"no gateway enrolled; AI qubes can have no network (in dom0: qvm-tags "
                    f"GATEWAY add {core.USE_TAG})")
        loose, net_unread = [], []
        for vm in vms:
            if core.UMBRELLA not in T(vm):
                continue
            try:
                if core.is_gateway(vm):
                    continue
                net = _netvm(vm)
            except (core.Unreadable, NetvmUnreadable):
                net_unread.append(f"the network, or whether it provides network, of {vm.name}")
                continue
            if net is not None and net not in registry \
                    and not (net in tags_by and core.PROXY in tags_by[net]):
                loose.append(f"{vm.name} on {net}")
        judged("AI networks", loose, net_unread,
               f"AI qubes on a network that is neither enrolled nor a project proxy: "
               f"{', '.join(sorted(loose))} (enroll it in dom0: qvm-tags NAME add "
               f"{core.USE_TAG}, or clear the qube's network)",
               "every AI qube's network (gateways aside) is an enrolled gateway, a project "
               "proxy (judged under project proxies), or none")

    # 4. the airlock: a drop box is never in AI space
    hybrids = sorted(vm.name for vm in vms if {projects.DROP_BOX, core.UMBRELLA} <= T(vm))
    add("fail" if hybrids else "pass", "drop boxes",
        f"{projects.DROP_BOX} qube(s) also {core.UMBRELLA}: {', '.join(hybrids)}" if hybrids
        else f"no {projects.DROP_BOX} qube is in AI space")

    # 4b. one qube, one instance: a qube in this instance's scope
    # that wears another's badges is routed on by that instance's file too,
    # and its hold and block denies act on it. A gateway or template the
    # operator gave both instances' use tags is shared on purpose.
    # A qube this instance only uses (its use tag) is judged too: built on or
    # routed through, it must not be in another instance's AI space either.
    crossed = sorted(f"{vm.name} ({', '.join(sorted(t for t in T(vm) if names.foreign(t)))})"
                     for vm in vms
                     if (T(vm) & {core.UMBRELLA, core.BIRTH_TAG, core.ADOPT_TAG,
                                  projects.DROP_BOX}
                         and any(names.foreign(t) for t in T(vm)))
                     or (core.USE_TAG in T(vm) and names.foreign_scope(T(vm))))
    add("fail" if crossed else "pass", "instances",
        f"qube(s) in this instance's scope wearing another qmcp instance's badges: "
        f"{'; '.join(crossed)} (a qube belongs to one instance: revoke it there, or take "
        f"the badges off in dom0)" if crossed
        else "no qube in scope wears another instance's badges")

    # 5. stray badges outside AI space. Slot badges are judged by the project
    # checks below, which fail on a misplaced one; a dump sink's badge belongs
    # outside AI space.
    # `qmcp-guarded` outside AI space is what a revoke or a reject leaves: it
    # only keeps AI space out (A7). `qmcp-use` is the operator's own tag.
    stray = sorted(vm.name for vm in vms if core.UMBRELLA not in T(vm)
                   and any(names.in_namespace(t)
                           for t in T(vm) if not birth.leftover(t)
                           and t != core.GUARDED and t != core.USE_TAG
                           and not projects.is_slot_tag(t)
                           and t != core.QUARANTINE
                           # A dump sink keeps `qmcp-birth` while its project
                           # lives: qmcp-mgmt sees it, never removes it.
                           and not (t == core.BIRTH_TAG and projects.DROP_BOX in T(vm))))
    add("warn" if stray else "pass", "stray badges",
        f"qmcp badges outside AI space: {', '.join(stray)}" if stray
        else "none in qmcp-mgmt's sight")

    # 5b. a revoke or a reject left part-way: blocked and guarded in AI space
    # until that command runs again.
    leaving, leaving_unread, unread_names = [], [], set()
    for vm in vms:
        # Also a qube in qmcp-mgmt's scope by its birth or adopt tag alone: a
        # revoke of one can stop part-way too.
        if T(vm) & {core.UMBRELLA, core.BIRTH_TAG, core.ADOPT_TAG}:
            try:
                left_by = core.leaving(vm)
            except core.Gone:
                continue
            except core.Unreadable as e:
                leaving_unread.append(str(e))
                unread_names.add(vm.name)
                continue
            if left_by:
                leaving.append(f"{vm.name} (qmcp {'revoke' if left_by == 'revoke' else 'restored reject'} "
                               f"{vm.name})")
    add("fail" if leaving else "pass", "left part-way",
        f"a revoke or reject stopped part-way, blocked: run it again: {', '.join(leaving)}"
        if leaving else "none")
    for msg in leaving_unread:
        add("error", "left part-way", msg)

    # 5c. a create that stopped part-way: every create takes `qmcp-birth` off
    # last, after its birth block (the birth order), so a qube that still
    # wears it (but a dump sink, which keeps it, and a qube the operator is
    # adopting), or the block with no revoke or reject to explain it, is one a
    # qmcp-mgmt that died left behind. A blocked one is
    # reached by nothing; one that stopped before its block is said as such.
    # A disposable wears `qmcp-birth` whenever its disposable template is one
    # qmcp-mgmt made (qubesd's `tag-created-vm-with`, and a disposable gets
    # its template's tags), whoever made it: no create of qmcp-mgmt's. In AI
    # space, unblocked, it is a disposable of an AI template like any other;
    # outside it, the gate's next pass takes the tag off (`inherited_birth`).
    gone_part_way = {x.split(" ", 1)[0] for x in leaving} | unread_names
    klass = {}
    for vm in vms:
        if core.BIRTH_TAG in T(vm) and projects.BLOCKED not in T(vm):
            try:
                klass[vm.name] = core.klass_of(vm)
            except core.Unreadable:
                klass[vm.name] = None           # judged as a create, then
    inherited = sorted(vm.name for vm in vms
                       if restored.inherited_birth(klass.get(vm.name), T(vm)))
    in_ai = {vm.name for vm in vms if klass.get(vm.name) == "DispVM"
             and core.UMBRELLA in T(vm) and projects.BLOCKED not in T(vm)}
    gone_part_way |= set(inherited) | in_ai
    if inherited:
        add("warn", f"inherited {core.BIRTH_TAG}",
            f"disposable(s) in qmcp's sight only by the {core.BIRTH_TAG} their template passed "
            f"on: {', '.join(inherited)}; the gate's next run takes it off")
    unfinished = sorted(
        vm.name for vm in vms
        if vm.name not in gone_part_way and core.ADOPT_TAG not in T(vm)
        and projects.DROP_BOX not in T(vm)
        and (core.BIRTH_TAG in T(vm)
             or {core.HELD_MARKER, projects.BLOCKED} <= T(vm)))
    add("warn" if unfinished else "pass", "unfinished creates",
        "a create stopped part-way (" + ", ".join(
            f"{n}: {'blocked' if projects.BLOCKED in T(by) else 'NOT blocked'}"
            for n, by in ((n, next(v for v in vms if v.name == n)) for n in unfinished))
        + "): it is no qube of yours, remove it in dom0 (qvm-remove)" if unfinished else "none")
    # 5d. any other qube that wears the block: a move that crosses slots puts
    # it on first and takes it off last, so one left wearing it is a move
    # that stopped part-way. Nothing reaches it until the badge comes off.
    blocked = sorted(vm.name for vm in vms
                     if projects.BLOCKED in T(vm) and vm.name not in gone_part_way
                     and vm.name not in unfinished)
    add("warn" if blocked else "pass", "blocked qubes",
        f"{', '.join(blocked)} wear(s) {projects.BLOCKED} with no create or revoke to explain "
        f"it: a move stopped part-way, so nothing reaches it; run the move again, or take the "
        f"badge off in dom0 (qvm-tags NAME del {projects.BLOCKED})" if blocked else "none")

    # 6. 1.x's badges, which grant nothing. The suffixed ones (owner,
    # tombstone, egress lock) qmcp-mgmt cannot take off (its tag.Remove is an
    # exact list), so the operator does, in dom0; the window badges
    # (`qmcp-open`, `qmcp-open-fw`) `qmcp manage` and `qmcp revoke` take off.
    olds = [(vm.name, sorted(t for t in T(vm) if birth.leftover(t))) for vm in vms]
    olds = [(n, ts) for n, ts in sorted(olds) if ts]
    opens = sorted(vm.name for vm in vms if T(vm) & {core.OPEN, core.OPEN_FW})
    shown = (["suffixed, take them off in dom0: "
              + "; ".join(f"qvm-tags {n} del {' '.join(ts)}" for n, ts in olds)] if olds else []) \
        + ([f"{core.OPEN} or {core.OPEN_FW} on {', '.join(opens)}: qmcp manage NAME (a "
            f"managed qube) or qmcp revoke NAME takes them off, or qvm-tags in dom0"]
           if opens else [])
    add("warn" if shown else "pass", "1.x badges",
        "1.x badges, which grant nothing now; " + "; ".join(shown) if shown else "none")

    # 7. no default disposable template outside AI space on a managed qube
    dd, dd_unread = [], []
    for vm in vms:
        # Managed qubes only. The role is read strictly here: `is_guarded` counts
        # one it cannot read as guarded, which would skip the qube unreported.
        if core.UMBRELLA not in T(vm) or core.GUARDED in T(vm):
            continue
        try:
            if core.is_gateway(vm):
                continue
            ref = core.default_dispvm_of(vm)
        except core.Unreadable as e:
            dd_unread.append(str(e).removeprefix("cannot read "))
            continue
        name = None if ref is None else str(getattr(ref, "name", ref))
        if name in unread:
            continue                        # its tags: the "qube tags" error names it
        if name and not (name in tags_by and core.UMBRELLA in tags_by[name]):
            dd.append(vm.name)
    if dd_unread:
        add("error", "default_dispvm", f"cannot read {', '.join(sorted(dd_unread))}")
    add("warn" if dd else "pass", "default_dispvm",
        f"managed qube(s) pointing at a disposable template outside AI space: "
        f"{', '.join(sorted(dd))} (point them at one in AI space, or at none)" if dd
        else "none")

    # 8. the policy, as qmcp-mgmt may learn it: the installed file read back
    # (policy.Get) against the one this release ships, and qrexec's own
    # answers (policy.EvalSimple) to what the file exists to decide.
    try:
        mgmt = policyread.own_name(run)
        instance = policyread.instance_of(mgmt)
    except policyread.PolicyReadError as e:
        add("error", "policy file", f"cannot tell which qmcp-mgmt this is: {e}")
    else:
        for status, item, detail in policyread.findings(
                hub, mgmt, instance, tags_by, run=run,
                share_dir=os.path.join(lib_dir, "share")):
            add(status, item, detail)

    def updates(name):
        return policyread.gets_updates(name, run=run)

    # 9. the services
    from qmcp.services import SERVICES
    missing = sorted(s for s in SERVICES if not os.path.isfile(os.path.join(rpc_dir, s)))
    add("fail" if missing else "pass", "services",
        f"not installed: {', '.join(missing)}" if missing else f"{len(SERVICES)} installed")

    # 10. the hub's proposals: a file that does not read, or an accept that
    # did not finish, is the operator's to read and close.
    try:
        rows = proposals.listing()
    except OSError as e:
        add("error", "proposal store", f"cannot read {proposals.PROPOSALS_DIR} "
                                       f"({e.strerror or type(e).__name__})")
    else:
        pending = sum(1 for r in rows if r["state"] == "pending")
        broken = [str(r["id"]) for r in rows if r["needs_closing"]]
        add("warn" if broken else "pass", "proposal store",
            f"proposal(s) {', '.join(broken)} with a file that does not read, or an accept "
            f"that did not finish: read them with qmcp proposal show N, then close them "
            f"with qmcp proposal reject N" if broken
            else f"{pending} pending, {len(rows) - pending} decided or expired")

    # 11. operator files
    caps_ok = budget.read_cap() is not None and budget.read_private_cap() is not None
    add("pass" if caps_ok else "fail", "disk caps",
        "pool-cap and private-cap readable" if caps_ok
        else f"{budget.CAP_PATH} or {budget.PRIVATE_CAP_PATH} missing or malformed (a fresh "
             f"qmcp-mgmt: qmcp setup; later: qmcp settings set)")
    audit_mode, audit_mode_problem = audit.install_mode()
    # Read as the services read it: a file that exists and does not read is
    # an error here, never "not set", since every hub spawn from a TemplateVM
    # is then refused.
    try:
        egress = birth.read_birth_egress()
    except OSError as e:
        egress = None
        add("error", "birth egress", f"{birth.BIRTH_EGRESS_PATH} does not read ({e}): every hub "
                                     f"spawn from a TemplateVM is refused until it does (qmcp "
                                     f"settings set --birth-egress)")
    if egress is None:
        pass
    elif egress and not (registry and egress in registry):
        add("warn", "birth egress", f"'{egress}' is not an enrolled gateway: the hub's spawns "
                                    f"from a TemplateVM are refused until it is one, or another is "
                                    f"set (qmcp settings set --birth-egress)")
    else:
        add("pass", "birth egress", egress or "not set: the hub's spawns from a TemplateVM are "
                                              "refused unless they ask for no network (qmcp "
                                              "settings set --birth-egress sets one)")

    # 12. the audit log. The records are judged in their own item below;
    # here they count the principals for the room retention needs.
    try:
        audit_records = projects.load()
    except projects.ProjectsUnreadable:
        audit_records = None
    _audit_mode(add, audit_mode, audit_mode_problem)
    _off_disk_asks(add, audit_mode, audit_mode_problem)
    lost = audit.dropped()
    if lost is not None:
        count, first = lost
        markers = " ".join(audit.dropped_paths()) or audit.DROPPED_PATH
        add("fail", "audit lines lost",
            (f"{count} line(s) could not be written since {first}"
             if count is not None else f"{markers}: does not read")
            + f": what they recorded is not on the log. Free space under "
              f"{os.path.dirname(audit.LOG_PATH)} if that is why, then remove the marker "
              f"(rm {markers})")
    # A caller's counter (the hourly cap and the day's budget, one file): one
    # that does not read refuses that principal's every change but a kill
    # (`audit.budget_left` fails closed).
    calls = os.path.join(core.RUN_DIR, "calls")
    for caller, rec in audit.counters(calls):
        path = os.path.join(calls, caller + audit.REFUSED_SUFFIX)
        if rec is None:
            add("fail", "audit counter",
                f"{caller}: {path} does not read: every change of that principal but a kill is "
                f"refused. Remove it (rm {path}); it is made again as it should be")
    for caller, count, first in audit.unlogged_refusals(calls):
        if count is None:
            continue                    # named above
        add("warn", "calls not logged",
            f"{caller}: {count} call(s) past {audit.REFUSALS_PER_HOUR} in an hour were "
            f"counted, not logged, since {first} (calls that changed nothing, and kills past its "
            f"daily budget); a principal that does that so often is worth a look. Removing the counter once read (rm "
            f"{os.path.join(calls, caller + audit.REFUSED_SUFFIX)}) also gives it a new day's "
            f"budget")
    for caller, today, over, first in audit.spent_budgets(calls):
        add("warn", "audit budget spent",
            f"{caller}: {today} line(s) today of its {audit.AUDIT_LINES_PER_DAY} a day"
            + (f"; {over} change(s) refused for its budget since {first}" if over else "")
            + (": its changes are refused until its next day (24 h of qmcp-mgmt's uptime)" if today >= audit.AUDIT_LINES_PER_DAY
               else ": it has a new day's share now")
            + ". A principal that busy is worth a look; removing its counter (rm "
              f"{os.path.join(calls, caller + audit.REFUSED_SUFFIX)}) gives it a new day's share "
              "and clears this")
    size = _safe(lambda: os.path.getsize(audit.LOG_PATH), 0)
    if size > audit.ROTATE_AT_BYTES:
        add("warn", "audit size", f"{size // (1024 * 1024)} MiB; the hourly timer rotates it "
                                  f"(qmcp-audit.timer), or by hand: qmcp audit rotate")
    _audit_retention(add, audit_records, audit_mode)
    _leftovers(add)
    _persistence(add)
    _passes(add)
    # 13. qubes back from a backup or a copy, held for the operator's review
    restored.findings(app, add)

    # 14. projects: the records, and the badges the rulebook routes on
    try:
        records = projects.load()
    except projects.ProjectsUnreadable as e:
        add("fail", "project records", f"{projects.PROJECTS_PATH}: {e}")
        return out
    if not os.path.exists(projects.PROJECTS_PATH):
        add("warn", "project records", f"{projects.PROJECTS_PATH} missing; no projects (qmcp setup writes it)")
    else:
        add("pass", "project records",
            f"{sum(1 for p in records.values() if p.label)} project(s) in {projects.PROJECTS_PATH}")
    out.extend(project_findings(vms, by_name, records, registry, tags_by))
    out.extend(model_qube_findings(app, vms, by_name, records, tags_by, hub, updates=updates))
    out.extend(lead_firewall_findings(app, by_name, records))
    out.extend(proxy_findings(vms, records, registry, tags_by))
    quotas = sum(p.quota for p in records.values() if p.quota)
    cap = budget.read_cap()
    if cap is not None and quotas > cap:
        add("warn", "project quotas",
            f"they add up to {quotas // 1024 ** 3} GiB, more than the pool cap: a lead refused by "
            f"the cap inside its quota learns that the rest of AI space is full")
    return out


#: A value that could not be read, as a listing shows it: never a qube name or a
#: state, so nothing that compares it can take it for none or for a gateway's
#: name. In the true-or-false fields (`gateway`, `dvmt`, `lead`, and a gateway
#: row's `in_ai_space` and `upstream_ignores_firewall`) it is truthy: test those
#: with `is True`.
UNREADABLE = core.UNREADABLE


def _shown(read):
    """For display only: the value, or `UNREADABLE` when the read fails, never
    a default. Every decision reads through the strict readers instead."""
    try:
        return read()
    except Exception:
        return UNREADABLE


def _netvm_name(vm):
    """For display: the network's name, None for none, `UNREADABLE` when it
    cannot be read. Every decision reads it with `_netvm`, which raises."""
    try:
        return _netvm(vm)
    except NetvmUnreadable:
        return UNREADABLE


class NetvmUnreadable(Exception):
    pass


def _netvm(vm):
    """The qube's network, or None for none (dom0 and a RemoteVM have no
    network). Raises NetvmUnreadable when it cannot be read: a failed read is
    never "no network"."""
    try:
        if core.klass_of(vm) in core.NO_NETWORK_CLASSES:
            return None
        ref = vm.netvm      # never getattr with a default: qubesadmin's read errors are AttributeErrors
    except Exception:
        raise NetvmUnreadable(core.name_of(vm)) from None
    return None if ref is None else str(getattr(ref, "name", ref))


def proxy_findings(vms, records, registry, tags_by) -> list:
    """`qmcp check`'s project-proxies item. A proxy carries out its clients'
    firewall rules and AI has root in it, so what bounds them is the proxy's
    own network: every qube wearing `qmcp-proxy` must be a member of exactly
    one slot, an AppVM or a StandaloneVM, no lead or model qube, and without
    the `qmcp-use` mark of an enrolled gateway; its own network an enrolled gateway the slot may use (a
    project's worker list; any enrolled one for p00), another proxy of the
    slot, or none; and every qube on it a member of that slot that is no
    lead. A read that fails is an error, never a pass. `records` None: the
    records did not read, and the item says so."""
    out: list = []
    add = lambda *a: out.append(Finding(*a))  # noqa: E731
    proxies = sorted(vm.name for vm in vms if core.PROXY in tags_by[vm.name])
    clients: dict = {}
    bad, cannot = [], []
    nets = {}
    for vm in vms:
        try:
            nets[vm.name] = _netvm(vm)
        except NetvmUnreadable:
            cannot.append(f"the network of {vm.name}")
            continue
        clients.setdefault(nets[vm.name], []).append(vm.name)
    by_name = {vm.name: vm for vm in vms}
    enrolled = set(registry or ())
    for name in proxies:
        vm, tags = by_name[name], tags_by[name]
        slots = projects.member_slots(tags)
        try:
            klass = core.klass_of(vm)
            dvmt = core.is_dvmt(vm)
        except core.Unreadable as e:
            cannot.append(str(e).removeprefix("cannot read "))
            continue
        why = []
        if core.UMBRELLA not in tags:
            why.append("is outside AI space")
        if klass not in WORKLOAD_KLASSES or dvmt:
            why.append(f"is a {'disposable template' if dvmt else klass}")
        if projects.LEAD in tags or projects.lead_slots(tags):
            why.append("is a lead")
        if projects.model_slots(tags):
            why.append("is a model qube")
        if core.USE_TAG in tags:
            # Enrolment never counts a proxy (`core.is_gateway`), but the tag
            # is the operator's mark of a router of his own: on a qube AI
            # runs, it is a mistake to undo in dom0.
            why.append(f"wears {core.USE_TAG}, the mark of an enrolled gateway "
                       f"(qvm-tags {name} del {core.USE_TAG}, in dom0)")
        if len(slots) != 1:
            why.append(f"is a member of {', '.join(sorted(slots)) or 'no slot'}, not of one")
        if records is None and slots - {projects.HUB_SLOT}:
            cannot.append(f"the project record of {name}'s slot")
        elif len(slots) == 1:
            slot = next(iter(slots))
            p = None if slot == projects.HUB_SLOT else (records or {}).get(slot)
            allowed = enrolled if slot == projects.HUB_SLOT \
                else set(p.named_networks()) & enrolled if p is not None else set()
            if name in nets:
                up = nets[name]
                if up is not None and up not in allowed and not (
                        up in tags_by and core.PROXY in tags_by[up]
                        and projects.member_slots(tags_by[up]) == {slot}):
                    why.append(f"is on {up}, which is neither a network {slot} may use nor "
                               f"one of its proxies")
            for c in sorted(clients.get(name, ())):
                ct = tags_by.get(c, set())
                if core.UMBRELLA not in ct or projects.member_slots(ct) != {slot}:
                    why.append(f"serves {c}, which is not a member of {slot} alone")
                elif projects.LEAD in ct or projects.lead_slots(ct):
                    why.append(f"serves the lead {c}")
        if why:
            bad.append(f"{name} {'; '.join(why)}")
    note = f"; cannot read {', '.join(sorted(set(cannot)))}" if cannot else ""
    if bad:
        add("fail", "project proxies", "; ".join(bad) + note)
    elif cannot:
        add("error", "project proxies", note[2:])
    elif proxies:
        add("pass", "project proxies",
            f"{len(proxies)} proxy(ies), each serving its own slot's members alone")
    else:
        add("pass", "project proxies", "none")
    return out


def project_findings(vms, by_name: dict, records: dict, registry, tags_by: dict) -> list:
    """The project invariants. The rulebook matches tags, not records, so a
    badge in the wrong place is a fail, not a warning: a slot badge outside AI
    space or left over from a deleted project is a dialog-free path for a lead.
    `tags_by` is the check's one tag read per qube; a qube missing from it is
    the check's "qube tags" error and judged by none of these."""
    vms = [vm for vm in vms if vm.name in tags_by]
    out: list = []
    add = lambda *a: out.append(Finding(*a))  # noqa: E731
    slots_on, unread = {}, []
    bad_outside, bad_shape, stale, templates_in, stray_leads = [], [], [], [], []

    def role(vm):
        """'template', 'gateway' or None; None too, noted, when it cannot be read."""
        try:
            return "template" if core.is_template(vm) else "gateway" if core.is_gateway(vm) else None
        except core.Unreadable as e:
            unread.append(str(e))
            return None

    for vm in vms:
        tags = tags_by[vm.name]
        members, leads = projects.member_slots(tags), projects.lead_slots(tags)
        dumps = {p[1] for p in map(projects.slot_badge_parts, tags) if p and p[0] == "dump"}
        has_lead_tag = projects.LEAD in tags
        if not (members or leads or dumps or has_lead_tag):
            continue
        slots_on[vm.name] = (members, leads, dumps)
        if core.UMBRELLA not in tags and (members or leads or has_lead_tag):
            bad_outside.append(vm.name)
        if dumps and (core.UMBRELLA in tags or projects.DROP_BOX not in tags):
            bad_outside.append(f"{vm.name} (a dump sink must be {projects.DROP_BOX} and outside AI space)")
        if (len(members) + len(leads) > 1 or (members and has_lead_tag)
                or bool(leads) != has_lead_tag or len(dumps) > 1 or (dumps and (members or leads))):
            bad_shape.append(vm.name)
        for slot in members | leads | dumps:
            if slot != projects.HUB_SLOT and slot not in records:
                stale.append(f"{vm.name} ({slot})")
        if projects.HUB_SLOT in leads:
            bad_shape.append(f"{vm.name} (p00 has no lead)")
        # The rulebook gives a lead's reach to whoever wears its badges, so a
        # holder that is not its slot's recorded lead fails, record or not.
        if leads or has_lead_tag:
            rec = records.get(next(iter(leads))) if len(leads) == 1 else None
            if rec is None or rec.lead != vm.name:
                stray_leads.append(vm.name)
        if (members or leads) and role(vm):
            templates_in.append(vm.name)
    add("fail" if bad_outside else "pass", "slot badges in AI space",
        f"badges a lead could route to: {', '.join(sorted(bad_outside))}" if bad_outside
        else "every member and lead in qmcp-mgmt's sight is in AI space; every sink outside it")
    add("fail" if bad_shape else "pass", "one slot per qube",
        f"conflicting slot badges: {', '.join(sorted(bad_shape))}" if bad_shape else "none")
    add("fail" if stale else "pass", "slot badges have records",
        f"badges of a slot with no project (left after a delete?): {', '.join(sorted(stale))}"
        if stale else "none")
    add("fail" if templates_in else "pass", "no template in a project",
        f"templates, disposable templates or gateways with slot badges: {', '.join(sorted(templates_in))}"
        if templates_in else "none")

    lead_bad, leaderless, tpl_warn, net_warn, sink_bad, sink_warn = [], [], [], [], [], []
    for p in sorted(records.values(), key=lambda p: p.slot):
        if p.slot == projects.HUB_SLOT:
            names = [p.dump] if p.dump else []
        else:
            names = [p.dump] if p.dump else []
            if p.lead is None:
                leaderless.append(f"{p.label} ({p.slot})")
            else:
                vm = by_name.get(p.lead)
                if vm is None:
                    lead_bad.append(f"{p.label}: {p.lead}")
                # A blocked lead is judged by the blocked item, and one held
                # for review by the restore item's warning: its record and
                # badges still agree.
                elif vm.name in tags_by and (not core.lead_badges_agree(
                        tags_by[vm.name] - {projects.BLOCKED, core.QUARANTINE}, p.slot)
                        or role(vm)):
                    lead_bad.append(f"{p.label}: {p.lead}")
            for t in p.templates:
                vm = by_name.get(t)
                if vm is None or (vm.name in tags_by and not _approvable_or_noted(
                        vm, tags_by[vm.name], unread)):
                    tpl_warn.append(f"{p.label}: {t}")
            for n in p.named_networks():
                if not registry or n not in registry:
                    net_warn.append(f"{p.label}: {n} is not an enrolled gateway")
            for vm in vms:
                if _member(tags_by[vm.name], p.slot):
                    try:
                        net = _netvm(vm)
                        disposable = core.klass_of(vm) == "DispVM"
                    except (NetvmUnreadable, core.Unreadable):
                        unread.append(f"cannot read the network or class of {p.label}'s member "
                                      f"{vm.name}")
                        continue
                    if net is not None and net not in p.named_networks() and not disposable \
                            and not (net in tags_by and core.PROXY in tags_by[net]
                                     and _member(tags_by[net], p.slot)):
                        net_warn.append(f"{p.label}: member {vm.name} is on {net}, not on the list")
        for name in names:
            vm = by_name.get(name)
            if vm is not None and name not in tags_by:
                continue                    # the check's "qube tags" error names it
            if vm is None or core.UMBRELLA in tags_by[name] \
                    or projects.dump_badge(p.slot) not in tags_by[name] \
                    or projects.DROP_BOX not in tags_by[name]:
                sink_bad.append(f"{p.slot}: {name}")
            else:
                try:
                    if _netvm(vm) is not None:
                        sink_warn.append(f"{p.slot}: {name} has a network")
                except NetvmUnreadable:
                    unread.append(f"cannot read the network of {p.slot}'s sink {name}")
        for name, (_, _, dumps) in slots_on.items():
            if p.slot in dumps and name not in names:
                sink_bad.append(f"{p.slot}: {name} wears the dump badge but is not the record's sink")
    lead_bad += [f"{name} wears lead badges but is not its slot's recorded lead (qmcp revoke "
                 f"{name} takes them off, with every other badge)" for name in stray_leads]
    add("fail" if lead_bad else "pass", "leads",
        f"record and badges disagree: {'; '.join(lead_bad)}" if lead_bad
        else "every lead wears exactly its slot's lead badges, and only leads do")
    if leaderless:
        add("warn", "projects without a lead", ", ".join(leaderless))
    if tpl_warn:
        add("warn", "approved templates", f"not a template in AI space (spawns refused; one of "
                                          f"yours is used once a clone of it is adopted): "
                                          f"{'; '.join(tpl_warn)}")
    if net_warn:
        add("warn", "worker networks", "; ".join(net_warn))
    add("fail" if sink_bad else "pass", "dump sinks",
        "; ".join(sink_bad) if sink_bad else f"every sink is {projects.DROP_BOX}, outside AI space, and named in its record")
    if sink_warn:
        add("warn", "dump sink network", "; ".join(sink_warn))
    # A `project dump` that died after its create and before its last badge
    # leaves a qube under the sink's name that its own retry refuses.
    bare = []
    for p in sorted(records.values(), key=lambda p: p.slot):
        name = _sink_default_name(p)
        if p.dump is None and name in tags_by and not _sink_badged(tags_by[name]):
            bare.append(name)
    if bare:
        add("warn", "unfinished dump sinks",
            f"named as a project's dump sink, which its record does not name, and wearing no "
            f"dump badge: {', '.join(bare)}: a qmcp project dump that did not finish? If it is "
            f"not yours, remove it (qvm-remove) and run the command again")

    unslotted = []
    for vm in vms:
        tags = tags_by[vm.name]
        if core.UMBRELLA not in tags or core.GUARDED in tags or projects.LEAD in tags \
                or projects.member_slots(tags) or projects.model_slots(tags):
            continue            # a model qube joins no slot: the model checks judge it
        try:
            if _workload(vm):
                unslotted.append(vm.name)
        except core.Unreadable as e:
            unread.append(str(e))
    if unslotted:
        add("warn", "managed qubes in no slot",
            f"{', '.join(unslotted)} (hub-only, copies by dialog; qmcp project move QUBE p00)")
    if unread:
        add("error", "project checks", "; ".join(sorted(set(unread))))
    return out


def _member(tags, slot: str) -> bool:
    """`core.is_member` on tags already read."""
    return core.UMBRELLA in tags and projects.member_badge(slot) in tags \
        and projects.LEAD not in tags


def lead_firewall_findings(app, by_name: dict, records: dict) -> list:
    """A lead's firewall is the operator's. A lead with no network needs
    none; a lead with one and no accepted rules on record (one given a network
    in dom0 after it was made without) is warned about until the operator
    accepts its current rules or sets its model. A lead with a network whose
    project's model is a qube fails: it should have none. The live rules are not compared with the accepted ones here:
    `qmcp project firewall NAME` shows both."""
    unaccepted, unread, sealed = [], [], []
    for p in sorted(records.values(), key=lambda p: p.slot):
        if p.slot == projects.HUB_SLOT or p.lead is None or p.lead not in by_name:
            continue
        try:
            net = _netvm(by_name[p.lead])
        except NetvmUnreadable:
            unread.append(f"{p.lead} (network)")
            continue
        if net is None:
            continue
        if p.model_qube is not None:
            # A lead whose model is a qube has no network: this one was given
            # one outside qmcp, so its project is no longer sealed.
            sealed.append(f"{p.label}: {p.lead} is on {net}, though its model is the qube "
                          f"{p.model_qube}")
            continue
        if p.lead_firewall is None:
            unaccepted.append(f"{p.label}: {p.lead}")
    out = []
    if sealed:
        out.append(Finding("fail", "model-qube leads", f"{'; '.join(sealed)}: clear its network "
                           f"(qvm-prefs LEAD netvm ''), or give the project a remote model with a "
                           f"new lead"))
    if unread:
        out.append(Finding("error", "lead firewalls", f"cannot read: {', '.join(unread)}"))
    if unaccepted:
        out.append(Finding("warn", "lead firewalls not accepted",
                           f"{', '.join(unaccepted)}: accept the current rules with qmcp project "
                           f"firewall NAME --accept-current, or set the model with --model HOST:PORT"))
    return out


# ------------------------------------------------------------------ gateways

def _template_chain(vm) -> list:
    """The templates a qube's system comes from: its template, and that one's,
    up to the TemplateVM (a disposable's template is a disposable template).
    Raises `core.Unreadable`: a chain it cannot read is not a short one."""
    chain, seen = [], set()
    ref = core.template_of(vm)
    while ref is not None and ref.name not in seen:
        seen.add(ref.name)
        chain.append(ref)
        ref = core.template_of(ref)
    return chain


def gateway_refusal(by_name: dict, name: str, hub=None) -> str | None:
    """None if `name` may be an enrolled gateway, else why not.

    It provides network; it carries out its clients' firewall rules, by
    Qubes' own marker, and is not a Whonix gateway (Whonix's `anon-gateway`
    tag), which carries the marker and applies none of its clients' rules
    (measured on Whonix 18); its system comes from no template the hub manages
    (every template in its chain outside AI space or guarded), since a
    template the hub edits could switch its firewall off; it is not the hub,
    a drop box or a member or lead of a project; it wears the operator's
    `qmcp-use`, and inside AI space it is guarded. A read that fails refuses
    it, until it reads.
    """
    try:
        return _gateway_refusal(by_name, name, hub)
    except core.Unreadable as e:
        return f"{e}, so it is refused until that reads"


def _gateway_refusal(by_name: dict, name: str, hub) -> str | None:
    """Why `name` cannot be enrolled, or None. `by_name` is qubesd's list as
    qmcp-mgmt sees it: its scope and the qubes tagged `qmcp-use`, so a qube
    outside both is no such qube to it."""
    vm = by_name.get(name)
    if vm is None or core.klass_of(vm) == "AdminVM":
        return (f"no such qube, or one outside AI space not tagged {core.USE_TAG} "
                f"(qvm-tags {name} add {core.USE_TAG}, in dom0)")
    if not core.is_netvm(vm):
        return "does not provide network"
    # A hub file that cannot be read means it is not known whether this qube is
    # the hub, which must refuse rather than enroll it: `read_hub` answers None
    # both for a file that is absent and for one it could not read, and `name
    # == None` is false for every qube.
    hub = core.read_hub() if hub is None else hub
    if hub is None:
        return f"{core.HUB_PATH} cannot be read, so it is not known whether it is the hub"
    if name == hub:
        return "is the hub"
    try:
        tags = _tags(vm)
    except core.Gone:
        return "no such qube"
    if core.PROXY in tags:
        return "is a project proxy, which a project's AI operates"
    if projects.DROP_BOX in tags or projects.LEAD in tags or projects.member_slots(tags) \
            or projects.lead_slots(tags):
        return "is a drop box, a lead or a project's member"
    if _held(tags):
        return HELD_WHY
    if names.foreign_scope(tags):
        return ("wears another qmcp instance's badges or its hold: that instance's AI may "
                "operate it, and its clients' firewall rules would be AI's to lift")
    if core.USE_TAG not in tags:
        return f"is not tagged {core.USE_TAG} (qvm-tags {name} add {core.USE_TAG}, in dom0)"
    if core.UMBRELLA in tags and core.GUARDED not in tags:
        return f"is in AI space without {core.GUARDED} (qmcp guard {name})"
    if gateways.WHONIX_GATEWAY_TAG in tags:
        return ("is a Whonix gateway, which applies none of its clients' firewall rules "
                "(measured): enroll a plain router in front of it instead")
    try:
        marker = vm.features.check_with_template(gateways.FIREWALL_FEATURE, None)
    except Exception:
        raise core.Unreadable(f"cannot read the {gateways.FIREWALL_FEATURE} feature of "
                              f"{name}") from None
    if marker in (None, "", "0", False, 0):
        return (f"Qubes' {gateways.FIREWALL_FEATURE} feature is not on for it (the qube's own "
                f"value, else its template's)")
    for tpl in _visible_chain(vm, by_name):
        tpl_tags = _tags(tpl)
        if core.UMBRELLA in tpl_tags and core.GUARDED not in tpl_tags:
            return f"its template {tpl.name} is one the hub manages (guard it, or use another)"
        if names.foreign_scope(tpl_tags):
            return (f"its template {tpl.name} wears another qmcp instance's badges or its "
                    f"hold (use another)")
    return None


def _visible_chain(vm, by_name: dict) -> list:
    """`_template_chain` up to the first template qmcp-mgmt cannot see: one
    outside its scope (a TemplateVM, or another qube not tagged `qmcp-use`),
    which the hub cannot manage,
    and whose own template it may not read. That cut is safe only where the
    unseen template ends the chain: an AppVM's or a standalone's template is a
    TemplateVM, which has none. A disposable's is a disposable template, an
    AppVM built on a template of its own that may be one the hub manages, so
    a chain cut there is unknown, never short: `Unreadable`."""
    chain, seen = [], set()
    cur, ref = vm, core.template_of(vm)
    while ref is not None and ref.name not in seen:
        if ref.name not in by_name:
            if core.klass_of(cur) == "DispVM":
                raise core.Unreadable(f"the disposable template {ref.name} of {core.name_of(cur)} "
                                      f"is not visible to qmcp (tag it {core.USE_TAG})")
            break
        seen.add(ref.name)
        chain.append(ref)
        cur, ref = ref, core.template_of(ref)
    return chain


def built_on(vm, by_name: dict, name: str) -> bool:
    """Is `name` in `vm`'s template chain, as far as qmcp-mgmt sees it? A
    chain cut at a disposable template it cannot see hides only that
    template's own template, a TemplateVM: for any other `name` the answer is
    known, and only for a TemplateVM is it unknown (`Unreadable`), so one
    such disposable does not make every question about the fleet unknown."""
    try:
        return name in {t.name for t in _visible_chain(vm, by_name)}
    except core.Gone:
        raise
    except core.Unreadable:
        target = by_name.get(name)
        if target is not None and core.klass_of(target) != "TemplateVM":
            return name in {t.name for t in _visible_chain_to_cut(vm, by_name)}
        raise


def _visible_chain_to_cut(vm, by_name: dict) -> list:
    """`_visible_chain`, stopping at the cut without raising."""
    chain, seen = [], set()
    ref = core.template_of(vm)
    while ref is not None and ref.name not in seen and ref.name in by_name:
        seen.add(ref.name)
        chain.append(ref)
        ref = core.template_of(ref)
    return chain


def gateway_rows(app) -> list:
    """The enrolled gateways as the operator reads them: each one, whether it
    is still usable and why not, its upstream, and whether that upstream
    ignores its firewall rules (a Whonix gateway hands its clients' traffic to
    Tor locally; measured on Whonix 18). Also what uses it. Raises
    `gateways.GatewaysUnreadable` when whether a qube is enrolled cannot be
    read: never an empty list."""
    enrolled = gateways.load(app)
    by_name = {vm.name: vm for vm in app.domains}
    records = _load_records()
    # Each qube read once, for every entry: one in AI space, or whose tags
    # cannot be read (it may be), with its network, UNREADABLE when not read.
    # A qube qubesd says is gone is no user.
    on = []
    for v in by_name.values():
        try:
            if core.UMBRELLA not in core.tags_of(v):
                continue
        except core.Gone:
            continue
        except core.Unreadable:
            pass
        on.append((v.name, _netvm_name(v)))
    rows = []
    for name in sorted(enrolled):
        vm = by_name.get(name)
        upstream = None if vm is None else _netvm_name(vm)
        up_vm = by_name.get(upstream) if upstream else None
        # A qube whose tags or network cannot be read may be on it: counted.
        users = sorted(n for n, net in on if net in (name, UNREADABLE))
        rows.append({"name": name,
                     "problem": gateway_refusal(by_name, name),
                     "in_ai_space": vm is not None and _shown(lambda: core.in_scope(vm)),
                     "upstream": upstream,
                     # An upstream out of qmcp-mgmt's sight (not tagged qmcp-use)
                     # cannot be judged: never "no".
                     "upstream_ignores_firewall": UNREADABLE if upstream == UNREADABLE or (
                         upstream and up_vm is None) else
                     up_vm is not None and _shown(
                         lambda: gateways.WHONIX_GATEWAY_TAG in _tags(up_vm)),
                     "used_by": users,
                     "projects": sorted(p.label for p in records.values()
                                        if p.label and name in p.named_networks())})
    return rows


# ------------------------------------------------------------------ model qubes

#
# A project's lead may use a self-hosted model: a model qube, guarded and with
# no network, which the lead reaches over qubes.ConnectTCP on port 11434 (the
# rulebook's A6 lines, one per slot, routed on `qmcp-model-pNN`). A lead whose
# model is a qube has no network itself. One model qube may serve several
# projects, one badge each; that is a path between them (`SHARED_MODEL_WARNING`).

MODEL_PORT = projects.MODEL_PORT

#: Said wherever a model qube is shared: the command's report, the window and
#: the docs. qmcp ships no filter.
SHARED_MODEL_WARNING = (
    "a model qube that serves several projects is a path between them: Ollama's API has "
    "no login and lets any client create, copy and delete models, so a hijacked lead can "
    "change the model another project's lead uses, or pass it data. It is safe only behind "
    "an API filter that lets inference calls through and nothing else; qmcp ships none")


def model_qube_refusal(by_name: dict, name: str, hub=None) -> str | None:
    """None if `name` may be a project's model qube, else why not.

    An AppVM or StandaloneVM in AI space (the command guards it; it never
    brings a qube into AI space, so neither can a proposal) that is no
    template, disposable template or gateway; not the hub, a drop box, a lead
    or a member of any project (one in p00 leaves p00 when it becomes a model
    qube); its system comes from no template the hub manages (every template in
    its chain outside AI space or guarded), since what runs in it comes from
    that template at every start. Serving another project already is no
    refusal: the command warns that it is shared. A read that fails refuses
    it, until it reads; so does a hub file that cannot be read."""
    try:
        return _model_qube_refusal(by_name, name, hub)
    except core.Unreadable as e:
        return f"{e}, so it is refused until that reads"


def _model_qube_refusal(by_name: dict, name: str, hub) -> str | None:
    vm = by_name.get(name)
    if vm is None or core.klass_of(vm) == "AdminVM":
        return "no such qube"
    hub = core.read_hub() if hub is None else hub
    if hub is None:
        return f"{core.HUB_PATH} cannot be read, so it is not known whether it is the hub"
    if name == hub:
        return "is the hub"
    klass = core.klass_of(vm)
    if klass not in ("AppVM", "StandaloneVM"):
        return f"is a {klass}; a model qube is an AppVM or a StandaloneVM"
    if core.is_dvmt(vm):
        return "is a disposable template"
    if core.is_netvm(vm):
        return "provides network"
    try:
        tags = _tags(vm)
    except core.Gone:
        return "no such qube"
    if projects.DROP_BOX in tags or _dump_slots(tags):
        return "is a drop box"
    if _held(tags):
        return HELD_WHY
    try:
        # Checked before anything changes: the model badge would refuse it
        # anyway, after the lead and the qube had lost their networks.
        if restored.in_scope(tags) and not restored.known(vm):
            return WAITS_WHY
    except core.Unreadable as e:
        return f"its {core.ID_FEATURE} label cannot be read ({e})"
    if core.UMBRELLA not in tags:
        return f"is outside AI space: guard it first (qmcp guard {name})"
    if projects.LEAD in tags or projects.lead_slots(tags):
        return "is a lead"
    others = projects.member_slots(tags) - {projects.HUB_SLOT}
    if others:
        return f"is a member of {', '.join(sorted(others))}"
    for tpl in _visible_chain(vm, by_name):
        tpl_tags = _tags(tpl)
        if core.UMBRELLA in tpl_tags and core.GUARDED not in tpl_tags:
            return f"its template {tpl.name} is one the hub manages (guard it, or use another)"
        if names.foreign_scope(tpl_tags):
            return (f"its template {tpl.name} wears another qmcp instance's badges or its "
                    f"hold (use another)")
    return None


def _dump_slots(tags) -> set:
    return {p[1] for p in map(projects.slot_badge_parts, tags) if p and p[0] == "dump"}


def model_qube_findings(app, vms, by_name: dict, records: dict, tags_by: dict, hub,
                        updates=None) -> list:
    """The model qubes, judged by the badges the rulebook routes on. A lead
    reaches whatever wears its slot's model badge on port 11434 (but the hub,
    a lead or a drop box, which the rulebook refuses first), so a badge in the
    wrong place fails: on a qube with a network (a model server with one is
    a way out for the lead around the firewall the operator owns: Ollama
    fetches a "model" from any host it is told to), outside AI space, on a
    member, lead, template, gateway, drop box or the hub, on a qube whose
    template the hub manages, or a badge its slot's record does not name; and
    on a qube dom0's policy gives Qubes' update proxy, an HTTP proxy out
    around "no network" (a `whonix-updatevm` tag, or a rule naming it), asked
    of qrexec itself (`updates`, policy.EvalSimple). An
    un-guarded model qube is a warning: the operator's maintenance window,
    during which the hub may operate it. So is a recorded model qube that is
    gone or unbadged: its lead just cannot reach it."""
    out: list = []
    bad, warn, unread = [], [], []
    holders = {}
    for vm in vms:
        if vm.name not in tags_by:
            continue
        slots = projects.model_slots(tags_by[vm.name])
        if slots:
            holders[vm.name] = slots
    for name in sorted(holders):
        vm, tags, slots = by_name[name], tags_by[name], holders[name]
        for slot in sorted(slots):
            rec = records.get(slot)
            if rec is None or not rec.label:
                bad.append(f"{name} wears {projects.model_badge(slot)}, which no project's record names")
            elif rec.model_qube != name:
                bad.append(f"{name} wears {projects.model_badge(slot)}, but {rec.label}'s record names "
                           f"{rec.model_qube or 'no model qube'}")
        if core.UMBRELLA not in tags:
            # Not the command's advice to guard it: a stray badge comes off.
            bad.append(f"{name} is outside AI space but wears a model badge, which the rulebook "
                       f"still routes on")
            continue
        try:
            why = _model_qube_refusal(by_name, name, hub)
        except core.Unreadable as e:
            unread.append(str(e).removeprefix("cannot read "))
            why = None
        # A hold is the restore item's warning: nothing reaches a held qube
        # until the operator accepts it, its leads included.
        if why and why != HELD_WHY:
            bad.append(f"{name}: {why}")
        if projects.HUB_SLOT in projects.member_slots(tags):
            label = next((records[s].label for s in sorted(slots)
                          if s in records and records[s].label), "PROJECT")
            bad.append(f"{name} is in p00: it copies into the hub's p00 qubes without a dialog "
                       f"(qmcp project firewall {label} --model-qube {name} takes it out)")
        try:
            net = _netvm(vm)
        except NetvmUnreadable:
            unread.append(f"the network of {name}")
            net = None
        if net is not None:
            bad.append(f"{name} has a network ({net}): its leads reach that network through it")
        if updates is None:
            unread.append(f"whether dom0's policy gives {name} the update proxy (not asked)")
        elif tags & {projects.BLOCKED, core.QUARANTINE}:
            # Denied every call while it wears either, its updates included:
            # the answer would be the hold's, not where its updates go after.
            unread.append(f"whether dom0's policy gives {name} the update proxy: asked once "
                          f"it is no longer held or blocked")
        else:
            try:
                if updates(name):
                    bad.append(f"{name}: dom0's policy gives it the update proxy, so its leads "
                               f"reach the network through it all the same")
            except policyread.PolicyReadError as e:
                unread.append(f"whether dom0's policy gives {name} the update proxy ({e})")
        if core.GUARDED not in tags:
            warn.append(f"{name} is not guarded: while it serves "
                        f"{', '.join(sorted(slots))}, the hub may operate it (qmcp guard {name} "
                        f"when its changes are done)")
    for p in sorted(records.values(), key=lambda p: p.slot):
        if not p.label or p.model_qube is None:
            continue
        if p.model_qube not in by_name:
            warn.append(f"{p.label}: its model qube {p.model_qube} does not exist")
        elif p.model_qube in tags_by and p.slot not in holders.get(p.model_qube, set()):
            warn.append(f"{p.label}: its model qube {p.model_qube} does not wear "
                        f"{projects.model_badge(p.slot)}, so its lead cannot reach it "
                        f"(qmcp project firewall {p.label} --model-qube {p.model_qube})")
    note = f"; cannot read {', '.join(sorted(set(unread)))}" if unread else ""
    if bad:
        out.append(Finding("fail", "model qubes", "; ".join(bad) + note))
    elif unread:
        out.append(Finding("error", "model qubes", note[2:]))
    else:
        out.append(Finding("pass", "model qubes",
                           f"{len(holders)} model qube(s), each in AI space with no network, in no "
                           f"slot, and named by its projects' records; no allow rule gives one "
                           f"the update proxy (an ask rule for qubes.UpdatesProxy cannot be seen "
                           f"from qmcp-mgmt: check dom0's policy for one)" if holders else "none"))
    if warn:
        out.append(Finding("warn", "model qubes", "; ".join(warn)))
    return out


# ------------------------------------------------------------------ role actions

class RoleError(Exception):
    pass


def _read_tags(vm) -> set:
    """`_tags` for a role action: a read that fails stops it, in words."""
    try:
        return _tags(vm)
    except core.Unreadable as e:
        raise RoleError(f"{e}; try again") from None


def _refuse_held(vm, name) -> None:
    if _held(_read_tags(vm)):
        raise RoleError(f"'{name}' {HELD_WHY}")


def _label(vm, name) -> None:
    """Label a qube before `manage` or `guard` adds a badge (`qmcp.restored`).
    A qube with no qmcp badge is the operator's to bring in, whatever label an
    earlier life left on it, so it is labelled afresh. One that wears a badge and
    carries another qube's label came back from a backup or a copy, and waits
    for review: refused, so a command can never stand in for an accept."""
    try:
        if restored.labelled(vm):
            return
        if restored.in_scope(_read_tags(vm)):
            raise RoleError(f"'{name}' wears qmcp badges but its {core.ID_FEATURE} label is missing or "
                            f"another qube's: it came back from a backup or a copy, or was "
                            f"badged outside qmcp, and waits for review (qmcp restored list)")
        restored.label(vm)
    except RoleError:
        raise
    except Exception as e:
        raise RoleError(f"'{name}' could not be labelled ({type(e).__name__}), so nothing was "
                        f"changed") from None


def _foreign_refusal(name, tags) -> str | None:
    """Why a qube cannot be this instance's: it wears another instance's
    badges, or the shared hold marker with no hold or block of this
    instance's beside it (another instance's hold)."""
    other = sorted(t for t in tags if names.foreign(t))
    if core.HELD_MARKER in tags and not tags & {core.QUARANTINE, projects.BLOCKED}:
        other.append(core.HELD_MARKER)
    if not other:
        return None
    # Every instance's file denies its own AI space and hub into a qube
    # wearing its hold or block, and a file that sorts first routes on its
    # badges: one qube is never two instances'.
    return (f"'{name}' wears another qmcp instance's badges ({', '.join(other)}): a qube "
            f"belongs to one instance only; that instance revokes it, or you take them off in "
            f"dom0 (qvm-tags {name} del TAG), before this one takes it")


def _target(app, name, from_hub: bool = False, adopt: bool = False, widens: bool = True):
    """The qube a role action acts on. With the hub file unread, any name may
    be the hub, so every action refuses. `from_hub`
    (an accepted proposal) is kept for its callers and changes nothing.
    `adopt` (manage, guard): a name qmcp-mgmt does not list may be a qube
    outside its scope, so the refusal names the step in dom0 that brings one
    into it, and a qube wearing another instance's badges is refused; with
    `widens` False (guard) only while it is not in AI space yet, since
    guarding one already in it only takes authority away."""
    if not core.valid_qube_name(name) or name not in app.domains:
        if adopt and core.valid_qube_name(name):
            raise RoleError(f"no qube named '{name}' in qmcp's sight: a qube outside its "
                            f"scope joins it once you run `qvm-tags {name} add "
                            f"{core.ADOPT_TAG}` in dom0")
        raise RoleError(f"no qube named '{name}'")
    hub = core.read_hub()
    if hub is None:
        raise RoleError(f"{core.HUB_PATH} cannot be read, so whether '{name}' is the hub is not "
                        f"known; fix it first (qmcp check)")
    if name == hub:
        raise RoleError(f"'{name}' is the hub; the hub is never in AI space")
    vm = app.domains[name]
    try:
        admin = core.klass_of(vm) == "AdminVM"
    except core.Unreadable as e:
        raise RoleError(f"{e}; try again") from None
    if admin:
        # Before any write: revoke would otherwise pin dom0's own default
        # disposable template before its shutdown failed.
        raise RoleError(f"'{name}' is dom0, which is never in AI space")
    tags = _read_tags(vm)
    if projects.DROP_BOX in tags:
        raise RoleError(f"'{name}' is a drop box ({projects.DROP_BOX}); a drop box is never in AI space")
    if adopt and (widens or core.UMBRELLA not in tags):
        why = _foreign_refusal(name, tags)
        if why:
            raise RoleError(why)
    return vm


def _is_gateway(vm) -> bool:
    try:
        return core.is_gateway(vm)
    except core.Unreadable as e:
        raise RoleError(f"{e}; try again") from None


def _pin_dispvm(vm, name) -> bool:
    """No default disposable template, set explicitly and read back: from AI
    space it could start a disposable outside it, and one that follows Qubes'
    global default would move with it. True when it changed the qube."""
    try:
        if core.default_dispvm_of(vm) is None and not vm.property_is_default("default_dispvm"):
            return False
        vm.default_dispvm = None
        if core.default_dispvm_of(vm) is not None or vm.property_is_default("default_dispvm"):
            raise RoleError(f"'{name}''s default disposable template did not read back as none")
        return True
    except core.Unreadable as e:
        raise RoleError(f"{e}; try again") from None
    except RoleError:
        raise
    except Exception as e:
        raise RoleError(f"'{name}''s default disposable template could not be pinned "
                        f"({type(e).__name__})") from None


def _network_enrolled(app, vm, name) -> None:
    """A qube joining AI space that is not itself a gateway must be on an
    enrolled gateway, or on none: `qmcp check` fails on any other, so the role
    action refuses first."""
    try:
        net = _netvm(vm)
    except NetvmUnreadable:
        raise RoleError(f"'{name}''s network cannot be read; try again") from None
    if net is not None and not _is_gateway(vm):
        # On a proxy of the one slot it is a member of: the project-proxies
        # item of `qmcp check` judges that proxy, as it judges every one.
        try:
            ref = vm.netvm
        except Exception:
            raise RoleError(f"'{name}''s network cannot be read; try again") from None
        try:
            mine = projects.member_slots(_tags(vm))
        except core.Unreadable as e:
            raise RoleError(f"{e}; try again") from None
        try:
            up = _tags(ref)
        except core.Gone:
            # Out of qmcp-mgmt's sight (an operator router): no project proxy,
            # which is always in scope; its enrolment below decides.
            up = set()
        except core.Unreadable as e:
            raise RoleError(f"{e}; try again") from None
        if core.PROXY in up and len(mine) == 1 and projects.member_slots(up) == mine:
            return
        try:
            enrolled = gateways.is_enrolled_strict(app, net)
        except gateways.GatewaysUnreadable as e:
            raise RoleError(f"'{name}' is on {net}, and whether that is an enrolled gateway "
                            f"cannot be told ({e})") from None
        if not enrolled:
            raise RoleError(f"'{name}' is on {net}, which is not an enrolled gateway: enroll it "
                            f"(in dom0: qvm-tags {net} add {core.USE_TAG}) or clear the qube's "
                            f"network first")


def outside_dependants(app, name: str) -> list:
    """The qubes the hub does not operate (outside AI space, or guarded: a model
    qube, a gateway, a guarded disposable template) whose template chain holds
    `name`, sorted: managed, `name` would hand the hub root in what they run.
    Raises
    `core.Unreadable` when the qube list, a chain or a qube's tags do not
    read: one that cannot be read may be among them."""
    out = []
    try:
        vms = list(app.domains)
    except Exception:
        raise core.Unreadable("cannot list the qubes") from None
    # Only as far as qmcp-mgmt sees: a qube outside its scope and untagged is
    # never listed, and a chain stops at a template it cannot see.
    seen = {core.name_of(v): v for v in vms}
    for vm in vms:
        n = core.name_of(vm)
        try:
            if n == name or core.klass_of(vm) == "AdminVM":
                continue
            if built_on(vm, seen, name):
                tags = core.tags_of(vm)
                if core.UMBRELLA not in tags or core.GUARDED in tags:
                    out.append(n)
        except core.Gone:
            continue
    return sorted(out)


def _named_few(names, most: int = 8) -> str:
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def _with_qube_lock(name, must: bool, fn, timeout=None, error=None, settle=None,
                    settles_itself: bool = False):
    """Run `fn(held)` holding the qube's lock (`core.qube_lock`), which the
    services hold from their check to their effect: a call already past its
    check lands before this command acts, and none lands after. `must`: a
    command that grants authority refuses when the lock is held past the
    wait. One that only takes authority away goes on without it, then waits
    for the lock again and runs `settle()`, whose words it adds: by then the
    calls that were in flight have finished, and no new one gets past its
    check, since the qube no longer resolves for it (out of AI space, guarded,
    open no more). Only when that second wait fails too does it say it went
    on without the lock. A name that is not a qube name takes no lock: the
    command refuses it in its own words. `settles_itself`: `fn(False)` waits
    for the lock again and settles inside, while it can still reach the qube
    (revoke, which lets go of the qube in its last step)."""
    if not core.valid_qube_name(name):
        return fn(False)
    lock = core.qube_lock(name, must=must, timeout=timeout)
    try:
        held = lock.__enter__()
    except core.QubeBusy as e:
        raise (error or RoleError)(str(e)) from None
    except core.Refusal as r:
        if not must:
            # A lock that cannot even be opened never stops a command that
            # only takes authority away: it goes on, unlocked, and says so.
            return fn(False) + UNLOCKED
        raise (error or RoleError)(f"'{name}''s lock cannot be taken ({r.payload.get('error')}), "
                                   f"so nothing was changed") from None
    if held:
        try:
            return fn(True)
        finally:
            lock.__exit__(None, None, None)
    out = fn(False)
    if settles_itself:
        return out
    if settle is None:
        return out + UNLOCKED
    late = core.qube_lock(name, must=False, timeout=timeout)
    try:
        got = late.__enter__()
    except core.Refusal:
        got = False
    try:
        return out + (settle() if got else UNLOCKED)
    finally:
        late.__exit__(None, None, None)


#: Said when a command that takes authority away went on without the lock.
UNLOCKED = ("; its lock could not be had (a call held it past the wait, or the lock "
            "could not be opened), so the command went on without it: check the qube "
            "(qmcp list) once any call on it has finished")


def manage(app, name, from_hub: bool = False) -> str:
    """`qmcp manage`, under the qube's lock (`_manage`)."""
    return _with_qube_lock(name, True, lambda held: _manage(app, name, from_hub))


def _manage(app, name, from_hub: bool = False) -> str:
    """`qmcp manage`. Refuses a qube wearing lead badges, or a project's
    member badge without being a managed qube of it (`slot_badge_refusal`).
    `from_hub`: the command an accepted `qube-manage` runs, which also refuses
    a template that a qube the hub does not operate is built on, or whose dependants
    cannot be read (`outside_dependants`); the operator's own command takes
    both. Devices are not read: qmcp-mgmt has no device method, and the
    proposal's reasons say so."""
    vm = _target(app, name, from_hub=from_hub, adopt=True)
    _refuse_held(vm, name)
    try:
        left = core.leaving(vm)
    except core.Unreadable as e:
        raise RoleError(f"whether a revoke or reject of '{name}' is under way cannot be read "
                        f"({e}): try again") from None
    if left:
        raise RoleError(f"a {left} of '{name}' has not finished: run it again first "
                        f"(qmcp {'revoke' if left == 'revoke' else 'restored reject'} {name})")
    before = _read_tags(vm)                           # a read that fails refuses
    # Again, on this later read: another instance may have badged it since.
    why = _foreign_refusal(name, before) or slot_badge_refusal(before, name)
    if why:
        raise RoleError(why)
    if from_hub:
        try:
            outside = outside_dependants(app, name)
        except core.Unreadable as e:
            raise RoleError(f"which qubes are built on '{name}' cannot be read ({e}), and one "
                            f"the hub does not operate may be: a hub's proposal cannot manage it "
                            f"(qmcp manage {name} yourself if you mean it)") from None
        if outside:
            raise RoleError(f"'{name}' is the template of qubes the hub does not operate "
                            f"(outside AI space or guarded) "
                            f"({_named_few(outside)}): a hub's proposal cannot manage it, since "
                            f"the hub would have root in what they run (qmcp manage {name} "
                            f"yourself if you mean it)")
    if _is_gateway(vm):
        raise RoleError(f"'{name}' provides network; gateways are always guarded (qmcp guard)")
    _network_enrolled(app, vm, name)
    _label(vm, name)
    pinned = _pin_dispvm(vm, name)          # before it joins AI space
    try:
        vm.tags.add(core.AI_MARKER)         # before ai-managed; it never comes off
        vm.tags.add(core.UMBRELLA)
    except Exception as e:
        raise RoleError(f"'{name}' could not be added to AI space ({type(e).__name__})"
                        + ("; its default disposable template was cleared" if pinned else "")) from None
    try:
        tags = _tags(vm)
    except core.Unreadable as e:
        raise RoleError(f"'{name}' is in AI space now"
                        + ("; its default disposable template was cleared" if pinned else "")
                        + f", but {e}; run qmcp manage {name} again") from None
    # A 1.x window badge grants nothing under this policy; it goes with the
    # other leftovers, so check has nothing to name on a managed qube.
    for t in sorted((tags & (birth.LEGACY_TIER_TAGS | {core.OPEN, core.OPEN_FW}))
                    | ({core.GUARDED} & tags)):
        vm.tags.discard(t)
    serves = projects.model_slots(tags)
    kind = _model_qube_kind(vm) if serves else False
    if kind is False:
        # No model qube, whatever it wears: qmcp check fails on the badge.
        return f"{name}: managed"
    return (f"{name}: managed; it is still the model qube of {', '.join(sorted(serves))}: "
            f"while it is managed the hub may operate it (qmcp guard {name} when its changes "
            f"are done" + (", which kills it if it runs)" if kind else ")"))


def slot_badge_refusal(tags, name: str) -> str | None:
    """Why `manage` refuses a qube for the slot badges it wears, or None. The
    rulebook routes on badges, not records: a lead badge, or a project's member
    badge on a qube that is not already managed in AI space, would hand the
    hub, through the qube it then operates, what that badge routes to."""
    tags = set(tags)
    if projects.LEAD in tags or projects.lead_slots(tags):
        return (f"'{name}' wears a lead's badges: managing it would hand the hub what they route "
                f"to; a project's lead changes with qmcp project lead, and qmcp revoke {name} "
                f"takes stray ones off")
    members = projects.member_slots(tags) - {projects.HUB_SLOT}
    if members and (core.UMBRELLA not in tags or core.GUARDED in tags):
        return (f"'{name}' wears the member badge of {', '.join(sorted(members))} without being "
                f"a managed qube of that slot: managing it would make it one; qmcp revoke {name} "
                f"takes the badge off, and qmcp project move puts a managed qube in a slot")
    return None


def _not_in_a_slot(vm, name, action: str) -> set:
    """The qube's tags, read once. Refuses the lead a project's record names
    (`qmcp project lead --remove` takes it away), and a member unless revoking.
    A qube wearing a lead badge that no record names is no lead: revoke takes
    the badges off, which is its fix, and guard refuses it until then.
    While the records do not read, revoke goes on, since it only takes
    authority away, and guard refuses."""
    tags = _read_tags(vm)
    if projects.LEAD in tags or projects.lead_slots(tags):
        try:
            p = projects.by_lead(projects.load(), name)
        except projects.ProjectsUnreadable as e:
            if action != "revoke":
                raise RoleError(f"'{name}' wears a lead's badges and the project records do not "
                                f"read ({e}), so whether it leads a project cannot be told; if it "
                                f"does not, qmcp revoke {name} takes them off") from None
        else:
            if p is not None:
                key = p.label or p.slot
                raise RoleError(f"'{name}' is the lead of {key}; use qmcp project lead {key} "
                                f"--remove first")
            if action != "revoke":
                raise RoleError(f"'{name}' wears a lead's badges, but no project's record names "
                                f"it as its lead: qmcp revoke {name} takes them off, with every "
                                f"other badge (it leaves AI space, and is killed if it runs)")
    if projects.member_slots(tags) and action != "revoke":
        raise RoleError(f"'{name}' is in a project slot; qmcp project move {name} none first")
    return tags


def guard(app, name, in_ai_space_only: bool = False) -> str:
    """`qmcp guard`, under the qube's lock (`_guard`). `in_ai_space_only`
    (`--only-in-ai-space`, which the window always sends) refuses a qube
    outside AI space instead of adding it, guarded: the window's view may be
    older than a revoke, and its Guard only takes authority away."""
    return _with_qube_lock(name, False, lambda held: _guard(app, name, in_ai_space_only),
                           settle=lambda: _settle_guard(app, name))


def _settle_guard(app, name) -> str:
    """After a guard that went on without the lock: a remove that was already
    past its check when the guard landed has finished by now."""
    if core.is_gone(app, name):
        raise RoleError(f"'{name}' was guarded, but a call that was already running then has "
                        f"removed it since")
    return ""


def _guard(app, name, in_ai_space_only: bool = False) -> str:
    vm = _target(app, name, adopt=True, widens=False)
    _refuse_held(vm, name)
    before = _not_in_a_slot(vm, name, "guard")      # a read that fails refuses
    if in_ai_space_only and core.UMBRELLA not in before:
        raise RoleError(f"'{name}' is outside AI space, and --only-in-ai-space refuses to add "
                        f"it (qmcp guard {name} without it adds it to AI space, guarded)")
    # The network decides only for a qube joining AI space: a guard of one
    # already in it only takes authority away, and an enrolment that does not
    # read must not stop it.
    joining = core.UMBRELLA not in before
    if joining:
        _network_enrolled(app, vm, name)
    _label(vm, name)
    serves = sorted(projects.model_slots(before))
    # A model qube's maintenance window closes (managed to guarded): what the
    # hub started in it while it was managed is stopped. It is killed right
    # after the guard lands, before any other read or write, so no later
    # failure leaves it guarded and still running (a second guard finds it
    # guarded and kills nothing). The kill ends the hub's processes, not its
    # files: what it left in /home, /usr/local or /rw (anywhere, in a
    # StandaloneVM) stays, and whatever is set to start from there runs at its
    # next start. One already guarded is left alone: the hub could not reach it, and
    # its leads may be using it. Only a kind of qube that can be a model qube is
    # killed: a gateway or a template wearing a stray badge is not (killing it
    # would take its clients' network, or break an update).
    candidate = bool(serves) and core.UMBRELLA in before and core.GUARDED not in before
    # A kind that cannot be read never stops the guard, which takes the hub's
    # authority away: it only stops the kill, and the operator is told.
    kind = _model_qube_kind(vm) if candidate else False
    to_kill = candidate and kind is True
    # Said with every outcome from the guard on, since a second guard finds
    # the qube guarded and says nothing of a kill.
    unknown = (f"whether it can be a model qube could not be read, so it was not killed: if it "
               f"runs and is no gateway or disposable template, kill it by hand (qvm-kill {name})"
               if candidate and kind is None else "")
    try:
        vm.tags.add(core.GUARDED)
    except Exception as e:
        # qubesd may have set the tag before the call failed: kill as if it
        # had, or a second guard would find it guarded and spare it.
        failed, done = type(e).__name__, (_kill_if_running(vm) if to_kill else "halted")
        if done not in ("halted", "killed"):
            raise RoleError(f"'{name}' may be guarded now, but the call failed ({failed}), and it "
                            f"could NOT be killed ({done}): a process the hub started in it may "
                            f"still run; kill it by hand (qvm-kill {name}), then run qmcp guard "
                            f"{name} again") from None
        raise RoleError(f"'{name}' may be guarded now, but the call failed ({failed})"
                        + ("; it was killed" if done == "killed" else "")
                        + (f"; {unknown}" if unknown else "")
                        + f"; run qmcp guard {name} again") from None
    tail = _kill_after_guard(vm, name, serves) if to_kill else ""
    if unknown:
        # Right after the guard lands, before any other read or write can fail
        # and hide it. The umbrella is already on (a candidate is in AI space);
        # a second guard strips any old tier tags.
        raise RoleError(f"'{name}' is guarded now, but {unknown}; then run qmcp guard {name} "
                        f"again")
    try:
        vm.tags.add(core.AI_MARKER)         # before ai-managed; it never comes off
        vm.tags.add(core.UMBRELLA)
    except Exception as e:
        raise RoleError(f"'{name}' is guarded now" + ("; it was killed" if tail else "")
                        + f", but it could not be added to AI space ({type(e).__name__}); run "
                        f"qmcp guard {name} again") from None
    try:
        tags = _tags(vm)
    except core.Unreadable as e:
        raise RoleError(f"'{name}' is guarded now, but {e}; run qmcp guard {name} again") from None
    for t in sorted(tags & birth.LEGACY_TIER_TAGS):
        vm.tags.discard(t)
    return f"{name}: guarded" + tail


def _kill_if_running(vm) -> str:
    """"halted" (it was not running), "killed", or the name of the error that
    left it running or its state unknown. Only "Halted" counts as not running:
    "NA" is qubesadmin's answer for a qube it cannot read, and a state that
    cannot be read is never taken for halted (a kill on a halted qube fails,
    and the state read after it decides)."""
    if _safe(vm.get_power_state, "unknown") == "Halted":
        return "halted"
    try:
        vm.kill()
    except Exception as e:
        return "halted" if _safe(vm.get_power_state, "unknown") == "Halted" else type(e).__name__
    # Read back: only a qube that reads halted, or one qubesd says is gone (a
    # disposable Qubes removed when it stopped), is down. One that reads up (a
    # start that landed right after the kill) or whose state cannot be read is
    # not known to be down.
    after = _safe(vm.get_power_state, "unknown")
    if after == "Halted" or _gone(vm):
        return "killed"
    return f"{after} after the kill" if after in ("NA", "unknown") else f"still {after} after the kill"


def _gone(vm) -> bool:
    """True only when qubesd says the qube no longer exists."""
    return core.is_gone(vm.app, core.name_of(vm))


def _model_qube_kind(vm):
    """True for an AppVM or a StandaloneVM that is no disposable template and
    provides no network (the kinds `model_qube_refusal` lets be a model qube),
    False for any other kind, None when that cannot be read."""
    try:
        return core.klass_of(vm) in ("AppVM", "StandaloneVM") and not core.is_dvmt(vm) \
            and not core.is_netvm(vm)
    except core.Unreadable:
        return None


def _kill_after_guard(vm, name, serves) -> str:
    """Kill a model qube that is running once its maintenance window closes:
    its leads' next connection starts it. The report's tail, in words; a kill
    that fails, its state not Halted, is a RoleError, so the command exits 1."""
    done = _kill_if_running(vm)
    if done == "halted":
        return ""
    if done != "killed":
        raise RoleError(f"'{name}' is guarded now, but it could NOT be killed ({done}): a process "
                        f"the hub started in it may still run; kill it by hand (qvm-kill {name})")
    return (f"; killed: what the hub had running in it while it was managed is stopped "
            f"(a lead of {', '.join(serves)} starts it again by connecting)")


def _kill_model_qube(report, slot, vm, name, managed: bool, guard_failed: str = "") -> None:
    """The model command's kill, in the report. A kill that fails stops the
    command before the record names the qube and before it wears this slot's
    badge, so the command gives no further lead a qube that may still run what
    was started in it. `guard_failed`: the guard step's own error, when that
    step failed and the guard may not have landed."""
    done = _kill_if_running(vm)
    started = ("the hub started in it while it was managed" if managed else
               "was started in it before it became a model qube")
    if done == "killed":
        report.append(f"{slot}: {name} killed: what {started} is stopped; its lead starts it "
                      f"again by connecting")
    elif done != "halted":
        state = (f"may not be guarded (that step failed too: {guard_failed})" if guard_failed
                 else "is guarded")
        raise ProjectError(f"{name} {state}, and it could NOT be killed ({done}): a process "
                           f"{started} may still run; kill it by hand (qvm-kill {name}), then "
                           f"run the command again")


def revoke(app, name, shutdown: bool = True, from_hub: bool = False, remove: bool = False) -> str:
    """`qmcp revoke`, under the qube's lock (`_revoke`). `remove`: then remove
    it (`--remove`).

    Every revoke takes the create lock before the qube's lock (never the
    reverse): the restore check holds it for its whole pass, so no hold lands
    between the block coming off and the last scope tag (`_let_go`). A
    create lock not had stops the revoke before that last step, blocked and
    guarded, still in sight. A project proxy is revoked under both project
    locks (the create lock among them, as a move takes them), so no create
    puts a qube on it between the check that nothing sits on it and its
    badges coming off."""
    try:
        target = _vm(app, name)
        proxy = target is not None and core.PROXY in _tags(target)
    except core.Unreadable:
        proxy = False               # `_revoke` reads it again, and refuses what it must
    def run(lock):
        try:
            created = bool(lock.__enter__())
        except (ProjectError, RuntimeError) as e:
            if proxy:
                raise _NoProjectLocks(str(e)) from None
            raise RoleError(str(e)) from None
        try:
            return created, _with_qube_lock(
                name, False,
                lambda held: _revoke(app, name, shutdown, from_hub, remove,
                                     project_locked=proxy, held=held, create_locked=created),
                settles_itself=True)
        finally:
            lock.__exit__(None, None, None)

    if proxy:
        try:
            _, out = run(_Exclusive())
        except _NoProjectLocks as e:
            # A create, or a project command, held the project locks past
            # their wait. A revoke only takes authority away, so the proxy is
            # braked without them: blocked (a blocked proxy serves no new
            # qube) and guarded, and killed; the let-go waits for a run that
            # has the locks to see again that it serves no one.
            raise RoleError(_brake_proxy(app, name, shutdown, from_hub, str(e))) from None
    else:
        # The brake first: a create in flight holds the create lock until its
        # reply, and a revoke must not wait that long to take authority away.
        # Not had within BRAKE_WAIT_S, the revoke blocks, guards and kills
        # without it and stops before its let-go; then it waits the create
        # lock's own time and runs again, to let go of the qube.
        try:
            _, out = run(_CreateLock(timeout=BRAKE_WAIT_S))
        except _NoCreateLock as first:
            report = getattr(first, "report", None)
            if report is None:
                raise
            if core.is_gone(app, name):
                return (f"{name}: blocked and killed, then removed by someone else before it "
                        f"left AI space")
            out = _let_go_later(app, name, shutdown, report, first.failed,
                                first.uuid)
    if remove:
        # Removed: its lock file and turnstile go too, as for every remove qmcp
        # makes, once this command has let the lock go (a file a call holds by
        # then is left for the gate's sweep; it grants nothing).
        core.retire_qube_locks(name)
    return out


class _NoProjectLocks(Exception):
    """A proxy's revoke could not have the project locks in their wait."""


def _brake_proxy(app, name: str, shutdown: bool, from_hub: bool, why: str) -> str:
    """A proxy's revoke whose project locks could not be had: the refusals a
    revoke makes before it changes anything (`_target`, held, the recorded
    lead, a proxy that serves anyone), then the revoke's first steps, which
    only take authority away: the leaving mark, `mcp-held`, `qmcp-blocked`,
    `qmcp-guarded`, and the kill unless `shutdown` is false. Returns what it
    did, for the refusal that says to run the revoke again; raises RoleError
    when it was refused or could not brake."""
    vm = _target(app, name, from_hub=from_hub)
    before = _read_tags(vm)
    if _held(before):
        raise RoleError(f"'{name}' is held for your review: reject it instead (qmcp restored "
                        f"reject {name}), which also removes its label")
    _not_in_a_slot(vm, name, "revoke")
    served = _proxy_clients(app, name)
    if served:
        raise RoleError(f"'{name}' is a proxy that serves {', '.join(served)}: clear their "
                        f"networks first (qvm-prefs QUBE netvm ''); nothing was changed")
    try:
        vm.features[core.LEAVING_FEATURE] = "revoke"
        for t in (core.HELD_MARKER, projects.BLOCKED, core.GUARDED):
            if t not in before:
                vm.tags.add(t)
    except Exception as e:
        raise RoleError(f"'{name}': the project locks could not be had ({why}), and it could not "
                        f"be blocked and guarded either ({type(e).__name__}): run qmcp revoke "
                        f"{name} again") from None
    done = "left running, as asked"
    if shutdown:
        done = _kill_if_running(vm)
        if done not in ("halted", "killed"):
            return (f"'{name}' is blocked and guarded now, so it serves no new qube and nothing "
                    f"reaches it, but it could NOT be killed ({done}): kill it by hand (qvm-kill "
                    f"{name}); the project locks could not be had ({why}), so it is still in AI "
                    f"space: run qmcp revoke {name} again")
        done = "killed" if done == "killed" else "not running"
    return (f"'{name}' is blocked and guarded now, so it serves no new qube and nothing reaches "
            f"it, and {done}; the project locks could not be had ({why}), so it is still in AI "
            f"space: run qmcp revoke {name} again")


def _settle_kill(app, name) -> str:
    """After a revoke that went on without the lock: a start that
    was already past its check has landed by now, so the qube is killed again
    and read back."""
    if core.is_gone(app, name):
        return ""
    done = _kill_if_running(app.domains[name])
    if done == "halted":
        return ""
    if done == "killed":
        return ("; a call that was already running started it again, so it was killed again "
                "once that call had finished")
    raise RoleError(f"'{name}': a call that was already running started it again, and it could "
                    f"NOT be killed ({done}): kill it by hand (qvm-kill {name})")


def _remove_refusal(app, vm, name, tags) -> str | None:
    """Why `revoke --remove` will not remove this qube, read before anything
    changes; None when it may. A guarded qube (a gateway is one), a model qube
    (by record or badge), a project's recorded lead, dump sink, approved
    template or worker network, a qube others are built on, start disposables
    from, reach the network through or use as their management disposable, GUI
    or audio qube, among the qubes in scope. A qube outside scope, dom0 or a
    global setting that uses it is not read: qubesd refuses that remove, after
    the revoke, which says so. A lead
    by its badges and the drop box are refused before this (`_not_in_a_slot`,
    `_target`). A read that fails refuses: a remove cannot be undone. A remove
    Qubes refuses all the same fails after the revoke, which says so."""
    if core.is_guarded(vm, tags):
        return (f"'{name}' is guarded: qmcp removes no guarded qube or gateway; qvm-remove it "
                f"by hand if you mean to")
    try:
        records = projects.load()
    except projects.ProjectsUnreadable as e:
        return f"the project records do not read ({e}), so whether '{name}' serves one is not known"
    serves = sorted(r.label or r.slot for r in records.values() if r.model_qube == name)
    if serves or projects.model_slots(tags):
        return (f"'{name}' is the model qube of {', '.join(serves) or 'a project'}: take it off "
                f"first (qmcp project firewall PROJECT --model-qube none)")
    named = sorted(r.label or r.slot for r in records.values() if name in (r.lead, r.dump))
    if named:
        return f"'{name}' is the lead or dump sink a project's record names ({', '.join(named)})"
    listing = sorted(r.label or r.slot for r in records.values()
                     if name in r.templates or name in r.networks)
    if listing:
        return (f"'{name}' is an approved template or worker network of {', '.join(listing)}: "
                f"take it off the list first (qmcp project edit)")
    users = []
    try:
        for other in list(app.domains):
            try:
                oname = core.name_of(other)
                if oname == name or core.klass_of(other) == "AdminVM":
                    # dom0's settings are no read of qmcp-mgmt's (nor are the
                    # global ones, or any qube outside scope): qubesd refuses a
                    # remove they block, and the revoke says it was not removed.
                    continue
                refs = (core.template_of(other), core.default_dispvm_of(other),
                        *core.service_qubes_of(other))
                if any(r is not None and _ref_name(r) == name for r in refs) \
                        or core.netvm_of(other) == name:
                    users.append(oname)
            except core.Gone:
                continue                # removed while it was read: it uses nothing
    except Exception:
        return f"which qubes use '{name}' could not be read, so it is not removed"
    if users:
        shown = ", ".join(sorted(users)[:5]) + (", ..." if len(users) > 5 else "")
        return (f"'{name}' is in use by {len(users)} qube(s) (their template, default "
                f"disposable template, network, management disposable, GUI or audio qube): "
                f"{shown}; qubesd would refuse the remove")
    return None




def _ref_name(ref):
    """The name a qube-valued property holds, None for none."""
    if ref is None or ref == "":
        return None
    return ref if isinstance(ref, str) else core.name_of(ref)


def _revoke(app, name, shutdown: bool = True, from_hub: bool = False,
            remove: bool = False, project_locked: bool = True, held: bool = True,
            create_locked: bool = True) -> str:
    """Block and guard it first, then strip every other AI-space badge, pin
    default_dispvm, kill the qube if it runs (unless `shutdown` is false) and
    read that back, remove it with `remove`, unblock it, and take
    `ai-managed` off last, read back: qmcp-mgmt reaches a qube only while it
    wears a scope tag. Blocked, nothing reaches it, no qrexec call wakes it
    and nothing is built on it (A0, `core.reference`); guarded, the hub's
    exec, copy and firewall writes stay out once the block is off (A7).
    `qmcp-guarded` stays. A step that fails before the unblock leaves it in AI
    space, blocked and guarded, and says to run the revoke again. `held`
    False: it went on without the qube's lock, so it waits for the lock again
    after its kill and kills again what a call already past its check
    started, while it can still reach the qube. `remove`: every refusal of it qmcp-mgmt can
    read is read first (`_remove_refusal`), so such a refused remove changes
    nothing; one qubesd refuses (dom0 or a global setting uses the qube) leaves
    it revoked and killed, which is the safe end, and says so.
    `create_locked` False: the create lock was not had, so it stops before
    the let-go (`_let_go`), blocked and guarded, and says to run it again.
    Restrictions such as an egress lock go too: revoke is yours. `from_hub`:
    the command an accepted `qube-revoke` runs, which also refuses a qube
    outside AI space
    (the hub cannot see it), and keeping running a qube the hub could run
    commands in (managed), whose processes would run on outside AI space."""
    vm = _target(app, name, from_hub=from_hub)
    before = _read_tags(vm)
    if _held(before):
        raise RoleError(f"'{name}' is held for your review: reject it instead (qmcp restored "
                        f"reject {name}), which also removes its label")
    if not from_hub and not before & {core.UMBRELLA, core.BIRTH_TAG, core.ADOPT_TAG}:
        # Seen only through the operator's qmcp-use tag (a revoked qube that
        # wears it stays in view): qmcp-mgmt may read it, never change it.
        raise RoleError(f"'{name}' is outside qmcp's scope: nothing to revoke; nothing was "
                        f"changed")
    if from_hub:
        if core.UMBRELLA not in before:
            raise RoleError(f"'{name}' is not in AI space: the hub revokes only a qube it can see")
        # A revoke that stopped part-way leaves it guarded and blocked: the
        # hub could run commands in it before, so it is killed still.
        reachable = (core.GUARDED not in before) or projects.BLOCKED in before
        if reachable and not shutdown:
            raise RoleError(f"the hub could run commands in '{name}', or the gate or a revoke "
                            f"blocked it, so a hub's proposal to revoke it kills it: propose it "
                            f"without shutdown false")
    _not_in_a_slot(vm, name, "revoke")
    if core.PROXY in before and not project_locked:
        raise RoleError(f"'{name}' became a project proxy while this command started; run it "
                        f"again; nothing was changed")
    served = _proxy_clients(app, name) if core.PROXY in before else []
    if served:
        # Left serving them, out of AI space, it would carry AI qubes' traffic
        # with no proxy check over it; the operator clears them first.
        raise RoleError(f"'{name}' is a proxy that serves {', '.join(served)}: clear their "
                        f"networks first (qvm-prefs QUBE netvm ''); nothing was changed")
    if remove:
        if not shutdown:
            raise RoleError("--remove kills the qube first: it cannot be left running")
        if core.UMBRELLA not in before:
            raise RoleError(f"'{name}' is not in AI space: --remove removes only a qube in AI "
                            f"space (qvm-remove it if you mean to); nothing was changed")
        why = _remove_refusal(app, vm, name, before)
        if why:
            raise RoleError(f"{why}; nothing was changed")
    # Blocked first, with the marker every instance shares before it, then
    # guarded: A0 then refuses every call into it, so no qrexec call starts it
    # again between the kill and the last step, and nothing is built on it;
    # A7 keeps the hub's exec, copy and firewall writes out once the block
    # comes off. qmcp-mgmt reaches a qube only while it wears a scope tag, so
    # `ai-managed` comes off last, and everything that needs the qube comes
    # before it: its network off a proxy, the badges, the pin, the kill and its
    # read-back, a remove. `qmcp-guarded` stays on after the revoke, as
    # `mcp-ai` does: it denies AI space and grants nothing.
    problems = []
    try:
        vm.features[core.LEAVING_FEATURE] = "revoke"
        for t in (core.HELD_MARKER, projects.BLOCKED, core.GUARDED):
            if t not in before:
                vm.tags.add(t)
    except Exception as e:
        raise RoleError(f"'{name}' could not be blocked and guarded first ({type(e).__name__}): "
                        f"run qmcp revoke {name} again") from None
    sealed = (f"'{name}' is blocked and guarded now, so nothing reaches it, nothing starts it "
              f"and nothing is built on it")
    # On a project proxy, which AI has root in: its network is cleared before
    # it leaves AI space, so no qube outside it is ever carried by one. A read
    # that fails does not stop the revoke, which only takes authority away;
    # `qmcp check` names a qube still on a proxy.
    cleared, problem = _off_a_proxy(vm, name)
    if problem:
        problems.append(problem)
    # Kept to the last step: the scope tags, which qmcp-mgmt reaches it by.
    keep = {core.UMBRELLA, core.GUARDED, projects.BLOCKED, core.BIRTH_TAG, core.ADOPT_TAG}
    try:
        now = _read_tags(vm)
    except RoleError as e:
        raise RoleError(f"{sealed}, but {e}; it stays in AI space: run qmcp revoke {name} "
                        f"again") from None
    # 1.x's suffixed badges stay: they grant nothing in 2.0, and the
    # operator takes them off (`qmcp check`'s "1.x badges").
    # A badge whose removal fails does not stop the others, nor the pin and
    # the kill below, which only take authority away; the read-back names it,
    # and the revoke then stops before the scope tags, still in AI space.
    for t in sorted((t for t in now if birth.removable(t) and t not in keep),
                    key=_removal_order):
        try:
            vm.tags.discard(t)
        except Exception as e:
            problems.append(f"{t} did not come off ({type(e).__name__})")
    try:
        left = sorted(t for t in _tags(vm) if birth.removable(t) and t not in keep)
    except core.Unreadable as e:
        left = None
        problems.append(f"its badges were taken off, but {e}")
    if left:
        problems.append(f"it still wears {', '.join(left)}")
    try:
        _pin_dispvm(vm, name)
    except RoleError as e:
        problems.append(str(e))
    msg = f"{name}: revoked" + (f"; {cleared}" if cleared else "")
    tail = ""
    if shutdown:
        # Killed, never asked: a guest the hub ran as root can ignore a
        # shutdown request, and a paused one refuses it. Read back: a qube that
        # is not known to be down stops the revoke here, still in AI space,
        # blocked and guarded, where nothing reaches it.
        done = _kill_if_running(vm)
        if done not in ("halted", "killed"):
            raise RoleError(f"{sealed}, but it could NOT be killed ({done}), so it stays in AI "
                            f"space: kill it by hand (qvm-kill {name}), then run qmcp revoke "
                            f"{name} again" + (f"; and {'; '.join(problems)}" if problems else ""))
        if done == "killed":
            msg += (", killed: what the hub had running in it was stopped"
                    + ("" if remove else "; what it wrote to disk stays"))
        if not held:
            # Went on without the lock: a start already past its check lands
            # by the time the lock is free again. Killed again here, while
            # qmcp-mgmt can still see the qube, never after it let go.
            try:
                tail = _late_settle(app, name, kill=True)
            except RoleError as e:
                raise RoleError(f"{sealed}, but {e}; it stays in AI space"
                                + f": run qmcp revoke {name} again"
                                + (f"; and {'; '.join(problems)}" if problems else "")) from None
    elif not held:
        tail = _late_settle(app, name, kill=False)
    if problems:
        state = ("killed" if shutdown else "left running, as asked")
        raise RoleError(f"{sealed}; it is {state}, but {'; '.join(problems)}; it stays in AI "
                        f"space: run qmcp revoke {name} again"
                        + ("; it was NOT removed" if remove else ""))
    if remove:
        # Removed while still in scope, the only time qmcp-mgmt may. One
        # qubesd refuses (a qube outside scope uses it) is revoked instead.
        err = _remove_qube(app, name)
        if not err:
            return msg + ", removed" + tail
        msg += f"; it was NOT removed ({err}): qvm-remove {name} by hand once Qubes allows it"
    try:
        _let_go(app, vm, name, "revoke", killed=shutdown, create_locked=create_locked)
    except _NoCreateLock as e:
        # Authority is gone; `revoke` lets go of the qube once it has the
        # create lock, and says this run's report then.
        e.report, e.failed = msg + tail, bool(remove)
        e.uuid = _uuid_or_none(vm)
        raise
    if remove:
        raise RoleError(msg + tail)
    return msg + tail


def _let_go(app, vm, name, command: str, killed: bool = False,
            create_locked: bool = False) -> None:
    """The last step of a revoke or a reject: the block, the marker, the
    leaving feature, then the scope tags, `ai-managed` last of those it
    wears, read back while the qube is still listed. qmcp-mgmt reaches a
    qube only while it wears one of them, so every step that needs the qube
    comes before the last one goes: a qube in scope only by `qmcp-adopt` or
    `qmcp-birth` loses that one last. Only under the create lock, which the
    command took before the qube's lock (`create_locked`): the restore check
    holds it for its whole pass and is the only writer of a hold, so once
    the block is off no pass judges the qube, and none holds it, before it
    leaves sight. Without that lock it stops here, blocked and guarded, in
    sight. From here A7 alone keeps the hub's exec out, and nothing of
    qmcp's is left to start it."""
    again = f"run qmcp {'revoke' if command == 'revoke' else 'restored reject'} {name} again"
    gone = f"'{name}' is guarded and out of every project" + (", killed" if killed else "")
    if not create_locked:
        raise _NoCreateLock(f"{gone}, its badges taken off, but the create lock could not be had "
                        f"(a create or the restore check held it past the wait), so it stays "
                        f"blocked, in AI space: {again}")
    try:
        worn = _tags(vm)
    except core.Unreadable as e:
        raise RoleError(f"{gone}, its badges taken off, but {e}: {again}") from None
    # The scope tags it wears, `ai-managed` last: the last one to come off
    # takes the qube out of sight, so it is the very last call.
    scope = [t for t in (core.BIRTH_TAG, core.ADOPT_TAG, core.UMBRELLA) if t in worn]
    try:
        if projects.BLOCKED in worn:
            vm.tags.discard(projects.BLOCKED)
        # The shared marker stays while another instance holds or blocks it.
        if not names.foreign_hold(worn):
            vm.tags.discard(core.HELD_MARKER)
        try:
            del vm.features[core.LEAVING_FEATURE]
        except KeyError:
            pass
        for t in scope[:-1]:
            vm.tags.discard(t)
    except core.Unreadable as e:
        _mark_again(vm, command)
        raise RoleError(f"{gone}, its badges taken off, but {e}: {again}") from None
    except Exception as e:
        _mark_again(vm, command)
        raise RoleError(f"{gone}, but its last badges could not be taken off "
                        f"({type(e).__name__}): {again}") from None
    last = scope[-1] if scope else None
    if last is not None:
        try:
            vm.tags.discard(last)
        except Exception as e:
            _mark_again(vm, command)
            raise RoleError(f"{gone}, but {last} could not be taken off "
                            f"({type(e).__name__}): {again}") from None
    # Read back while it may still be read: a qube still listed says what it
    # wears; one out of scope is out of qmcp-mgmt's sight, which is the end.
    if name not in app.domains:
        return
    try:
        still = core.tags_of(vm) & {core.UMBRELLA, core.BIRTH_TAG, core.ADOPT_TAG,
                                    projects.BLOCKED, core.QUARANTINE}
    except core.Gone:
        return
    except core.Unreadable:
        raise RoleError(f"'{name}' is guarded and out of every project, but whether it still "
                        f"wears a scope tag could not be read back: {again}") from None
    if still:
        if still & {core.UMBRELLA, core.BIRTH_TAG, core.ADOPT_TAG}:
            _mark_again(vm, command)
        raise RoleError(f"'{name}' is guarded and out of every project, but it still wears "
                        f"{', '.join(sorted(still))}: {again}")


def _mark_again(vm, command: str) -> None:
    """`ai-managed` did not come off in the last step, after the block and
    the leaving mark did: both go back on, so the qube is again sealed, kept
    out of the restore hold and `unblock`, and named by `qmcp check` until the
    command runs again. Best-effort: the command's own error says to run it
    again either way, and the read-back is its answer."""
    for step in (lambda: vm.tags.add(core.HELD_MARKER),     # the marker before the block
                 lambda: vm.tags.add(projects.BLOCKED),
                 lambda: vm.features.__setitem__(core.LEAVING_FEATURE, command)):
        try:
            step()
        except Exception:
            pass


def _late_settle(app, name, kill: bool = True) -> str:
    """Wait for the qube's lock again, after a revoke went on without it, and
    (`kill`) kill again what a call already past its check started
    (`_settle_kill`); with `--no-shutdown` the wait alone lets the calls in
    flight finish. UNLOCKED when that wait fails too."""
    if not core.valid_qube_name(name):
        return UNLOCKED
    late = core.qube_lock(name, must=False)
    try:
        got = late.__enter__()
    except core.Refusal:
        got = False
    try:
        return (_settle_kill(app, name) if kill else "") if got else UNLOCKED
    finally:
        late.__exit__(None, None, None)


def listing(app, everything: bool = False) -> list:
    """One row per qube in AI space. `everything` adds every other qube but
    dom0, with state None: the operator's window offers them when a qube joins
    AI space, as a lead's template, and as a gateway to enroll."""
    rows = []
    for vm in app.domains:
        klass = _shown(lambda: core.klass_of(vm))
        if klass == "AdminVM":
            continue
        try:
            tags = _tags(vm)
        except core.Gone:
            continue
        except core.Unreadable:
            tags = None             # listed as UNREADABLE: it may be in AI space
        st = UNREADABLE if tags is None else None if core.UMBRELLA not in tags else \
            "guarded" if core.is_guarded(vm, tags) else "managed"
        if st is None and not everything:
            continue
        tpl = _shown(lambda: core.template_of(vm))
        slots = set() if tags is None else projects.member_slots(tags) | projects.lead_slots(tags)
        rows.append({
            "name": vm.name, "state": st, "klass": klass,
            "template": tpl if tpl in (None, UNREADABLE) else str(getattr(tpl, "name", tpl)),
            "netvm": _netvm_name(vm),
            "power": _safe(vm.get_power_state, "unknown"),
            # What the tags say is not known when they cannot be read: never empty.
            "slot": UNREADABLE if tags is None else ",".join(sorted(slots)) or None,
            "lead": UNREADABLE if tags is None else projects.LEAD in tags,
            # The slots whose lead reaches it as their model qube.
            "model": UNREADABLE if tags is None else
            ",".join(sorted(projects.model_slots(tags))) or None,
            "gateway": _shown(lambda: core.is_gateway(vm)),
            "proxy": UNREADABLE if tags is None else core.PROXY in tags,
            "dvmt": _shown(lambda: core.is_dvmt(vm)),
            "badges": None if tags is None else
            sorted(t for t in tags if birth.controlled(t) or t in (projects.DROP_BOX, core.USE_TAG)),
        })
    return rows


def _audit_mode(add, mode, problem) -> None:
    """The install's audit mode."""
    if problem:
        add("fail", "audit mode", f"{problem}: every line goes to RAM until it reads "
                                  f"(write disk, ram or none to {audit.MODE_PATH})")
    elif mode != "disk":
        add("warn", "audit mode", f"{mode}: " + (
            "no qmcp audit line is written, of any call" if mode == "none" else
            "the install's lines go to the RAM log under /run, gone at shutdown"))
    else:
        add("pass", "audit mode", "disk")


def _off_disk_asks(add, mode, problem) -> None:
    """A record that asked 1.x to keep its project's lines off disk (`audit`
    ram or off), which this release ignores: a failure while the install
    writes to disk, since what it asked to keep off is being written."""
    asks = projects.off_disk_asks()
    if not asks:
        return
    named = ", ".join(f"{slot} ({label})" if isinstance(label, str) else slot
                      for slot, label in asks)
    if mode == "disk" and not problem:
        add("fail", "project audit", f"{named}: the record asks for its lines off disk (audit ram "
                                     f"or off), which this release ignores, and this install "
                                     f"writes every line to {audit.LOG_PATH}. Move that work to "
                                     f"its own instance with audit mode ram (README, A second "
                                     f"instance), or accept disk: the next project command's save "
                                     f"drops the key")
    else:
        add("pass", "project audit", f"{named}: the record asks for its lines off disk; this "
                                     f"install's mode ({mode}) keeps every line off disk")


#: Tests replace this: whether a systemd unit is active (None when that
#: cannot be told).
TIMER_CHECK = None


def unit_active(unit: str):
    """Whether systemd runs `unit`: True, False, or None when that cannot be
    told (no systemctl)."""
    if TIMER_CHECK is not None:
        return TIMER_CHECK(unit)
    import subprocess
    try:
        done = subprocess.run(["systemctl", "is-active", "--quiet", unit],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.returncode == 0


#: Tests replace this: whether a systemd unit is in the failed state (None
#: when that cannot be told).
FAILED_CHECK = None
#: qmcp-mgmt's passes: the restore check's floor (every 15 s) and the event daemon (the restore check at once).
PASS_TIMER, PASS_SERVICE = "qmcp-pass.timer", "qmcp-pass.service"
EVENTS_SERVICE = "qmcp-events.service"


def unit_failed(unit: str):
    """Whether systemd holds `unit` failed (its last run ended in an exit
    status the unit does not count as success): True, False, or None when that
    cannot be told."""
    if FAILED_CHECK is not None:
        return FAILED_CHECK(unit)
    import subprocess
    try:
        done = subprocess.run(["systemctl", "is-failed", "--quiet", unit],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.returncode == 0


def _passes(add) -> None:
    """The units the design's bounds rest on: the pass timer is the restore
    hold's floor, so it not running, or its last run failing (an uncaught
    error exits 1, which the unit does not count as success), fails. The event
    daemon has a floor under it: amber."""
    problems, worries = [], []
    active = unit_active(PASS_TIMER)
    if active is None:
        add("error", "passes", f"cannot tell whether {PASS_TIMER} runs")
    elif not active:
        problems.append(f"{PASS_TIMER} is not running, so a restored qube no event announced is "
                        f"never held (systemctl enable --now {PASS_TIMER}, in qmcp-mgmt's "
                        f"template)")
    failed = unit_failed(PASS_SERVICE)
    if failed is None:
        add("error", "passes", f"cannot tell whether {PASS_SERVICE}'s last run failed")
    elif failed:
        problems.append(f"the last run of {PASS_SERVICE} failed (journalctl -u {PASS_SERVICE} "
                        f"in qmcp-mgmt says why; qmcp gate runs it by hand)")
    state = unit_active(EVENTS_SERVICE)
    if state is None:
        add("error", "passes", f"cannot tell whether {EVENTS_SERVICE} runs")
    elif not state:
        worries.append(f"{EVENTS_SERVICE} is not running: the restore check waits for the next "
                       f"15 s pass instead of running at once (systemctl enable --now "
                       f"{EVENTS_SERVICE}, in qmcp-mgmt's template)")
    if problems:
        add("fail", "passes", "; ".join(problems + worries))
    elif worries:
        add("warn", "passes", "; ".join(worries))
    elif active and failed is False:
        add("pass", "passes", f"{PASS_TIMER} and {EVENTS_SERVICE} run")


def leftover_paths() -> list:
    """State an earlier build kept on qmcp-mgmt's /rw that no release reads
    or writes now, where it exists: the removed-qube records, the replaced
    labels, the audit clock, and the log's padding. Each holds no audit line.
    Beside the audit-dropped marker, so tests that move it move these."""
    lib = os.path.dirname(audit.DROPPED_PATH)
    paths = [os.path.join(lib, n) for n in ("removed", "replaced-labels", "audit-clock")]
    paths.append(audit.LOG_PATH + audit.PAD_LEFTOVER_SUFFIX)
    return [p for p in paths if os.path.lexists(p)]


def planted_paths(rw_config: str | None = None) -> list:
    """Code in /rw/config that a start of qmcp-mgmt would run, or binds it would
    make, if custom-persist were off: an rc.local with a command in it (the
    stock one is comments only), anything in rc.local.d, and any bind-dirs
    file. qmcp-mgmt's user cannot write there, so one is root's doing."""
    rw = RW_CONFIG if rw_config is None else rw_config
    found = []
    rc = os.path.join(rw, "rc.local")
    if os.path.lexists(rc) and not _comments_only(rc):
        found.append(rc)
    for sub in ("rc.local.d", "qubes-bind-dirs.d"):
        d = os.path.join(rw, sub)
        if os.path.isdir(d) and not os.path.islink(d):
            found += [os.path.join(d, n) for n in sorted(os.listdir(d))]
        elif os.path.lexists(d):
            found.append(d)
    return found


def _comments_only(path: str, limit: int = 1 << 20) -> bool:
    """Whether `path` is a regular file of comments and blank lines alone. A
    link, a FIFO or another non-file, one too big or unreadable is not: the
    caller names it. Opened without following a link and without blocking."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return False
        data = os.read(fd, limit + 1)
    except OSError:
        return False
    finally:
        os.close(fd)
    lines = data.splitlines()
    # A start runs the file itself, so the kernel honours its first line: a
    # "#!" line is a command, accepted only as the stock shells.
    if lines and lines[0].startswith(b"#!") and lines[0].rstrip() not in SHELLS:
        return False
    return all(not l.strip() or l.lstrip().startswith(b"#") for l in lines)


#: The interpreter lines a comment-only rc.local may carry (Qubes' own is #!/bin/sh).
SHELLS = (b"#!/bin/sh", b"#!/bin/bash")


def _escaped(text: str) -> str:
    """`text` with every character outside printable ASCII, and the quote and
    backslash, written as an escape: a name that cannot move the cursor, end
    a line or close a quote where it is shown."""
    return "".join(c if " " <= c <= "~" and c not in "'\\" else
                   ("\\x%02x" % ord(c) if ord(c) < 256 else "\\u%04x" % ord(c) if ord(c) < 65536
                    else "\\U%08x" % ord(c)) for c in text)


def _persistence(add) -> None:
    """Whether a compromise of qmcp-mgmt can outlive a restart as code."""
    try:
        planted = planted_paths()
    except OSError as e:
        add("error", "persistence", f"cannot read {RW_CONFIG} ({type(e).__name__})")
        return
    on = os.path.exists(PERSIST_FLAG)
    if planted:
        # The names are root's choice in qmcp-mgmt, so they are shown escaped
        # and never put in the command: it removes the fixed paths they sit under.
        shown = ", ".join(_escaped(p) for p in planted)
        fixed = sorted({os.path.join(RW_CONFIG, os.path.relpath(p, RW_CONFIG).split(os.sep)[0])
                        for p in planted})
        add("fail", "persistence",
            f"{shown}: code left to run at a start of {names.MGMT}, which only root there can "
            f"write: treat it as a sign of compromise. "
            + ("custom-persist keeps it from running. " if on else "It runs at every start. ")
            + f"Look at it, then remove it from dom0: qvm-run -u root {names.MGMT} 'rm -rf "
              f"{' '.join(fixed)}'")
    if not on:
        add("fail", "persistence",
            f"custom-persist is off: code a compromise leaves in {RW_CONFIG}, /home or /usr/local "
            f"runs again at every start of {names.MGMT}. In dom0: qvm-service {names.MGMT} "
            f"custom-persist on, then restart {names.MGMT}")
    elif not planted:
        add("pass", "persistence", f"custom-persist is on; {RW_CONFIG} holds no command in "
                                   f"rc.local and nothing in rc.local.d or qubes-bind-dirs.d")


def _leftovers(add) -> None:
    found = leftover_paths()
    if found:
        add("warn", "leftovers", f"{', '.join(found)}: left by an earlier build; nothing reads "
                                 f"them and they hold no audit line, but they go into every "
                                 f"backup of qmcp-mgmt. Remove them in qmcp-mgmt (rm -rf "
                                 f"{' '.join(found)})")


def _audit_retention(add, records, mode) -> None:
    """Rotated logs are removed by age: the setting must read, the timer that
    removes them must run, and the budgets of every principal for that many
    days must fit the log's disk."""
    active = unit_active(audit.AUDIT_TIMER)
    if active is None:
        add("error", "audit timer", f"cannot tell whether {audit.AUDIT_TIMER} runs")
    elif not active:
        add("fail", "audit timer", f"{audit.AUDIT_TIMER} is not running, so the audit log is "
                                   f"neither rotated nor its old files removed (systemctl "
                                   f"enable --now {audit.AUDIT_TIMER}, in qmcp-mgmt's template)")
    if os.path.exists(audit.LOG_PATH + audit.ROTATING_SUFFIX):
        add("warn", "audit retention", f"{audit.LOG_PATH}{audit.ROTATING_SUFFIX} is there: a "
                                       f"rotation stopped part-way; the next one takes it over")
    try:
        foreign = audit.unpruned()
    except OSError as e:
        foreign = None
        add("error", "audit retention", f"{os.path.dirname(audit.LOG_PATH)} does not list "
                                        f"({type(e).__name__})")
    if foreign:
        shown = ", ".join(foreign[:5]) + (f" and {len(foreign) - 5} more" if len(foreign) > 5 else "")
        add("warn", "audit retention", f"{shown} in {os.path.dirname(audit.LOG_PATH)}: not named "
                                       f"as `qmcp audit rotate` names a log, so no retention "
                                       f"removes it; once it is kept where you want it, remove "
                                       f"it by hand")
    keep = audit.keep_days()
    if keep is None:
        add("fail", "audit retention", f"{audit.KEEP_DAYS_PATH} does not read, or holds neither "
                                       f"a number of days (1-{audit.KEEP_DAYS_MAX}) nor off: no "
                                       f"rotated log is removed until it does (qmcp settings set "
                                       f"--audit-keep-days)")
        return
    if keep == "off":
        add("warn", "audit retention", "off: rotated logs are never removed, and fill "
                                       f"{os.path.dirname(audit.LOG_PATH)} by the day")
        return
    if mode != "disk":
        add("pass", "audit retention", f"{keep} days (the install's lines are not on disk)")
        return
    principals = None if records is None else 1 + sum(1 for p in records.values() if p.lead)
    need = None if principals is None else audit.room_needed(principals, keep)
    free = audit.free_bytes()
    if need is None or free is None:
        add("warn", "audit retention", f"{keep} days; whether it fits cannot be read (the "
                                       f"records or the free space under "
                                       f"{os.path.dirname(audit.LOG_PATH)})")
    elif need > free:
        add("warn", "audit retention",
            f"{keep} days: {principals} principal(s) at their full {audit.AUDIT_LINES_PER_DAY} "
            f"lines a day, about {audit.LINE_BYTES} bytes each, need {need // 1024 ** 2} MiB, "
            f"and {os.path.dirname(audit.LOG_PATH)} has {free // 1024 ** 2} MiB free: free space, "
            f"or keep fewer days (qmcp settings set --audit-keep-days)")
    else:
        add("pass", "audit retention", f"{keep} days; a full budget for every principal fits")


def settings(app) -> dict:
    """The operator files the services re-read on every call, read the way
    they read them, and the disk AI space uses against the cap."""
    hub = core.read_hub()
    try:
        used = budget.persistent_sum(app)
    except Exception:
        used = None
    return {
        "hub": hub,
        "name_prefix": birth.read_name_prefix(),
        "pool_cap": budget.read_cap(),
        "private_cap": budget.read_private_cap(),
        "ai_space_bytes": used,
        "birth_egress": _birth_egress_setting(),
        "gateways_enrolled": _safe(lambda: len(gateways.load(app))),
        # None: the file does not read (lines go to RAM; nothing is removed).
        "audit_mode": (lambda m: None if m[1] else m[0])(audit.install_mode()),
        "audit_keep_days": audit.keep_days(),
    }


# ------------------------------------------------------------------ projects (operator)
#
# Every command below holds two locks: the record file's, and the create lock
# the services hold through a create. So a command waits for any create in
# flight, and a create that waited for a command checks its caller again
# before it acts. Each command checks everything it can before it changes
# anything. Adding authority, it writes the record last: a new lead is no
# principal until its record names it. Removing authority, it takes the
# lead's badges first, then the record, then the qubes. It touches a recorded
# lead only while that qube wears the slot's lead badge.
# The rulebook routes on badges, so a step that fails half-way leaves badges
# that `qmcp check` reports. A failed command's exception carries `report`,
# the steps it completed.

class ProjectError(RoleError):
    pass


_SIZE_UNITS = {"": 1, "B": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}
LEAD_LABEL = "purple"
SINK_LABEL = "black"
#: How long removing a project's qube waits for it to halt after a kill.
HALT_WAIT_S = 60.0


def _quota(value) -> int:
    if isinstance(value, bool) or value is None:
        raise ProjectError("a project needs a disk quota (e.g. 40G)")
    if isinstance(value, int):
        if value <= 0:
            raise ProjectError("a size must be positive")
        n = value
    else:
        n = parse_size(value)
    if n > projects.MAX_QUOTA:
        raise ProjectError("a quota is at most 1 EiB")
    return n


def parse_size(text) -> int:
    """Bytes from `40G`, `512M`, `1T` or a plain number."""
    import re
    m = re.fullmatch(r"\s*([0-9]+)\s*([BKMGT]?)(?:i?B)?\s*", str(text), re.I | re.ASCII)
    if not m:
        raise ProjectError(f"'{text}' is not a size (e.g. 40G)")
    n = int(m.group(1)) * _SIZE_UNITS[m.group(2).upper()]
    if n <= 0:
        raise ProjectError("a size must be positive")
    return n


def _vm(app, name):
    """The qube called `name`, or None when there is none. A lookup that fails
    raises `core.Unreadable`: it is no proof that the qube is gone."""
    if not core.valid_qube_name(name):
        return None
    try:
        return app.domains[name] if name in app.domains else None
    except Exception:
        raise core.Unreadable(f"cannot look up {name}") from None


def _load_records() -> dict:
    try:
        return projects.load()
    except projects.ProjectsUnreadable as e:
        raise ProjectError(f"{projects.PROJECTS_PATH} is unreadable ({e}); fix it before changing projects")


def _project(records: dict, key: str):
    p = projects.find(records, key)
    if p is None or p.slot == projects.HUB_SLOT:
        raise ProjectError(f"no project '{key}'")
    return p


#: How deep this process holds both project locks: an accepted proposal takes
#: them before it runs its command, which then takes them again.
_HELD = [0]


class _Exclusive:
    """Both locks, for one project command (see above). Re-entrant within the
    process: a second flock on a new descriptor of the same file would wait
    for the first, here, and fail when the records lock gives up (30 s)."""

    def __enter__(self):
        if _HELD[0]:
            _HELD[0] += 1
            self.nested = True
            return self
        self.nested = False
        self.records_lock = projects.Locked()
        self.records_lock.__enter__()
        try:
            self.fd = budget.acquire_create_lock(queue=True)
        except core.Refusal:
            self.records_lock.__exit__(None, None, None)
            raise ProjectError("a create is in progress; try again in a moment") from None
        except BaseException:
            # Anything else (an OSError, an interrupt) lets go of the records
            # lock it took and is raised as itself; nothing is held after.
            self.records_lock.__exit__(None, None, None)
            raise
        _HELD[0] = 1
        return self

    def __exit__(self, *exc):
        _HELD[0] -= 1
        if not self.nested:
            os.close(self.fd)
            self.records_lock.__exit__(*exc)
        return False


class _NoCreateLock(RoleError):
    """A revoke or reject that took authority away but stopped before its
    let-go: the create lock was not had. A revoke sets `report` (what it did)
    and `failed` (a remove Qubes refused, which ends in an error)."""
    report = None
    failed = False
    uuid = None


def _uuid_or_none(vm):
    """The qube's UUID, or None when it does not read: the let-go then
    cannot prove it is the same qube, and refuses."""
    try:
        return restored._uuid(vm)
    except core.Unreadable:
        return None


def _let_go_later(app, name: str, killed: bool, report: str, failed: bool,
                  uuid: str | None) -> str:
    """A revoke's let-go alone, once the create lock is had (its full wait),
    then the qube's: the first run blocked, guarded and killed the qube and
    stopped short of it. Under both locks the qube is read again, and let go
    of only if it is the same qube (its UUID), still blocked, guarded, marked
    leaving by a revoke and not held: anything else (an operator's command
    meanwhile, a qube removed and its name reused, a hold) stops here with the
    qube in sight. Nothing of the first run is done again."""
    again = f"run qmcp revoke {name} again"
    lock = _CreateLock()
    created = bool(lock.__enter__())
    try:
        def go(held):
            vm = _vm(app, name)
            if vm is None:
                return "gone"
            tags = _read_tags(vm)
            same = uuid is not None and restored._uuid(vm) == uuid
            if not (same and projects.BLOCKED in tags and core.GUARDED in tags
                    and core.QUARANTINE not in tags and core.leaving(vm) == "revoke"):
                raise RoleError(f"{name}: taken out of every project, blocked and killed, but "
                                f"it changed before it could leave AI space (another command, "
                                f"or a qube of that name made again): it stays in AI space; "
                                f"{again}")
            _let_go(app, vm, name, "revoke", killed=killed, create_locked=created)
            return ""
        try:
            done = _with_qube_lock(name, False, go, settles_itself=True)
        except _NoCreateLock:
            raise RoleError(f"{name}: taken out of every project, blocked and killed, but the "
                            f"create lock could not be had (a create or the restore check held "
                            f"it past the wait), so it stays blocked, in AI space: {again}") from None
        except core.Unreadable as e:
            raise RoleError(f"{name}: taken out of every project, blocked and killed, but it "
                            f"could not be read again ({e}), so it stays blocked, in AI space: "
                            f"{again}") from None
        except RoleError as e:
            if str(e).startswith(f"{name}: taken out of every project"):
                raise
            raise RoleError(f"{report}; then: {e}") from None
    finally:
        lock.__exit__(None, None, None)
    if done == "gone":
        return f"{name}: blocked and killed, then removed by someone else before it left AI space"
    if failed:
        raise RoleError(report)
    return report


#: How long a revoke waits for the create lock before it takes authority away
#: without it (and finishes once it has it).
BRAKE_WAIT_S = 2


class _CreateLock:
    """The create lock alone, for a revoke or a reject, taken before the
    qube's lock (never after it): the restore check holds it for its whole
    pass, so while the command holds it no hold lands on the qube it lets go
    of. `with _CreateLock() as had:` `had` False when it was not had within
    the wait; the command then takes authority away all the same and stops
    before its let-go. Inside `_Exclusive` (an accepted proposal, a proxy's
    revoke) this process holds it already: a second flock on a new
    descriptor would wait for the first."""

    def __init__(self, timeout: float | None = None):
        self.timeout = timeout          # None: the create lock's own wait

    def __enter__(self) -> bool:
        self.fd = None
        if _HELD[0] or _CREATE_HELD[0]:
            _CREATE_HELD[0] += 1
            self.counted = True
            return True
        self.counted = False
        try:
            self.fd = budget.acquire_create_lock(timeout=self.timeout, queue=True)
        except core.Refusal:
            return False
        _CREATE_HELD[0] += 1
        self.counted = True
        return True

    def __exit__(self, *exc):
        if self.counted:
            _CREATE_HELD[0] -= 1
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        return False


#: How deep this process holds the create lock alone (`_CreateLock`).
_CREATE_HELD = [0]


def hold_project_locks():
    """Both project locks, held across several commands (an accepted proposal
    holds them from its second tick through its command)."""
    return _Exclusive()


class Report(list):
    """A command's report: its lines, and the steps that did not complete.
    Whether a command failed is read from `failed`, never from its text: a
    line holds names, and a name may hold any word."""

    def __init__(self):
        super().__init__()
        self.failed: list = []

    def fail(self, line: str) -> None:
        self.append(line)
        self.failed.append(line)


def _run(command, *args, **kwargs) -> Report:
    """Run a project command under both locks. Its exception, if any, carries
    `report`: the steps that completed before it failed."""
    report = Report()
    with _Exclusive():
        try:
            command(report, *args, **kwargs)
        except core.Unreadable as e:
            # A read that failed stops the command where it was, in words. The
            # report holds the steps that completed; a write after the last of
            # them may have landed too, so the message never says that nothing
            # changed.
            err = ProjectError(f"{e}; stopped there (qmcp check shows what is left)")
            err.report = list(report)
            raise err from None
        except Exception as e:
            e.report = list(report)
            raise
    return report


def _template_name(vm):
    ref = core.template_of(vm)
    return None if ref is None else str(getattr(ref, "name", ref))


def approvable_template(vm, tags) -> bool:
    """A template a project may approve: a TemplateVM or disposable template
    in AI space. Raises `core.Unreadable`."""
    return core.UMBRELLA in tags and core.is_template(vm)


def _approvable_or_noted(vm, tags, unread) -> bool:
    """`approvable_template` for `qmcp check`: a read that fails is noted and
    counts as approvable, so the item warns only on what it read."""
    try:
        return approvable_template(vm, tags)
    except core.Unreadable as e:
        unread.append(str(e))
        return True


def _approvable_quiet(vm) -> bool:
    """Whether a lead's own template goes first on the approved list: one a
    read fails on does not (the list is the operator's to give then)."""
    try:
        return approvable_template(vm, _tags(vm))
    except core.Unreadable:
        return False


def _check_templates(app, names) -> list:
    out = []
    for name in names:
        vm = _vm(app, name)
        try:
            ok = vm is not None and approvable_template(vm, _read_tags(vm))
        except core.Unreadable:
            raise ProjectError(f"whether '{name}' is a template cannot be read; try again") from None
        if not ok:
            raise ProjectError(f"'{name}' is not a template or disposable template in AI space")
        if _held(_read_tags(vm)):
            raise ProjectError(f"'{name}' {HELD_WHY}")
        if name not in out:
            out.append(name)
    if not out:
        raise ProjectError("a project needs at least one approved template")
    return out


def _usable_gateway(app, net: str) -> None:
    """An enrolled gateway that still qualifies. One that stopped (`qmcp check`
    fails on it) is refused here, as a project's network or a lead's, until it
    is fixed or its `qmcp-use` taken off; the services refuse it too, so no new qube lands
    on it while it stays enrolled. Whether it is enrolled that cannot be read
    refuses."""
    try:
        enrolled = gateways.is_enrolled_strict(app, net)
    except gateways.GatewaysUnreadable as e:
        raise ProjectError(f"whether '{net}' is an enrolled gateway cannot be read ({e}); try "
                           f"again") from None
    if not enrolled:
        raise ProjectError(f"'{net}' is not an enrolled gateway (in dom0: qvm-tags {net} add "
                           f"{core.USE_TAG}, on a qube that provides network)")
    why = gateway_refusal({vm.name: vm for vm in app.domains}, net)
    if why:
        raise ProjectError(f"'{net}' is enrolled but not usable: {why}")


def _check_networks(app, names) -> list:
    out = []
    for name in names:
        net = None if name in (None, "none") else name
        if net is not None:
            _usable_gateway(app, net)
        if net in out:
            raise ProjectError(f"network '{name}' is listed twice")
        out.append(net)
    if not out:
        raise ProjectError("a project needs at least one worker network (a gateway, or none)")
    return out


def _check_lead_netvm(app, name):
    if name in (None, "none"):
        return None
    _usable_gateway(app, name)
    return name


def _lead_network(app, source: str, origin: str, lead_netvm):
    """The network a new lead will have: the one given, or for a promoted
    lead its own (so does a re-entered one). Either way it must be enrolled,
    or none."""
    if source in ("promote", "existing"):
        vm = _vm(app, origin)
        try:
            current = None if vm is None else _netvm(vm)
        except NetvmUnreadable:
            raise ProjectError(f"the network of '{origin}' cannot be read") from None
        if lead_netvm not in (None, "none", current):
            raise ProjectError("a promoted lead keeps its own network, since no network moves: "
                               "give it none (--lead-netvm none), or make a fresh lead")
        if lead_netvm == "none":
            return None
        return None if current is None else _check_lead_netvm(app, current)
    return _check_lead_netvm(app, lead_netvm)


def _lead_rules(app, source: str, origin: str, lead_netvm, model):
    """(canonical model or None, the rules qmcp-mgmt writes into the new lead or None).
    A lead with a network gets "model endpoint only", so it needs a model; a
    promoted lead keeps its own network unless given none, and that network
    must be enrolled. A lead with no network needs no firewall."""
    net = _lead_network(app, source, origin, lead_netvm)
    if model is None:
        if net is not None:
            raise ProjectError("a lead with a network needs its model endpoint (--model HOST:PORT): "
                               "qmcp-mgmt writes its firewall to allow that endpoint, and DNS for "
                               "a host name, nothing else")
        return None, None
    try:
        model = firewall.model_text(model)
    except firewall.FirewallError as e:
        raise ProjectError(str(e)) from None
    if net is None:
        raise ProjectError("a lead with no network reaches no model endpoint; drop --model")
    return model, firewall.endpoint_rules(model)


#: The classes the operator's commands take as a lead's source or a qube to
#: move between slots (a lead's disposables, kept ones too, are members by birth).
WORKLOAD_KLASSES = ("AppVM", "StandaloneVM")
#: `--lead-class`: what a fresh lead made from a template is.
LEAD_CLASSES = ("appvm", "standalone")


def _workload(vm, proxy_ok: bool = False) -> bool:
    """An AppVM or a StandaloneVM that is no template, disposable template or
    gateway: a qube the operator's commands take as a lead's source or move
    between slots. One that provides network, a project proxy included, is
    none, so no lead is ever made from a proxy; `proxy_ok`, for a move, lets a
    proxy through (a gateway still is none). Raises Unreadable."""
    return core.klass_of(vm) in WORKLOAD_KLASSES and not core.is_template(vm) \
        and not (core.is_gateway(vm) if proxy_ok else core.is_netvm(vm))


def _hubs_own_qube(app, name, what: str):
    """A managed AppVM or StandaloneVM of the hub's (p00 or no slot): a lead's
    clone source or a qube to promote. Never a template, gateway, guarded qube,
    lead, drop box or another project's member."""
    vm = _vm(app, name)
    tags = set() if vm is None else _tags(vm)
    if core.UMBRELLA not in tags:
        raise ProjectError(f"no qube '{name}' in AI space")
    if not _workload(vm):
        raise ProjectError(f"{what} must be an AppVM or a StandaloneVM, not a template or gateway")
    if core.GUARDED in tags or projects.DROP_BOX in tags:
        raise ProjectError(f"'{name}' is guarded or a drop box")
    if _held(tags):
        raise ProjectError(f"'{name}' {HELD_WHY}")
    if not restored.known(vm):
        raise ProjectError(f"'{name}' {WAITS_WHY}")
    if projects.LEAD in tags or projects.lead_slots(tags):
        raise ProjectError(f"'{name}' already leads a project")
    if projects.model_slots(tags):
        raise ProjectError(f"'{name}' is a model qube of {', '.join(sorted(projects.model_slots(tags)))}")
    if projects.member_slots(tags) - {projects.HUB_SLOT}:
        raise ProjectError(f"'{name}' is another project's member; move it to p00 first")
    return vm


def _existing_lead(app, name):
    """(qube, slot) of a lead the operator re-enters (`--lead-existing`, the
    2.0 migration): a managed AppVM or StandaloneVM that already wears
    `qmcp-lead` and the lead badge of exactly one slot, which no record
    holds. Never a guarded qube, a drop box, a model qube or a member."""
    vm = _vm(app, name)
    tags = set() if vm is None else _tags(vm)
    if core.UMBRELLA not in tags:
        raise ProjectError(f"no qube '{name}' in AI space")
    if not _workload(vm):
        raise ProjectError("the lead must be an AppVM or a StandaloneVM, not a template or gateway")
    if core.GUARDED in tags or projects.DROP_BOX in tags:
        raise ProjectError(f"'{name}' is guarded or a drop box")
    if _held(tags):
        raise ProjectError(f"'{name}' {HELD_WHY}")
    if projects.BLOCKED in tags:
        # Left by a revoke or a move that did not finish: never turned back
        # into a project. qmcp check names it; finish or undo that first.
        raise ProjectError(f"'{name}' wears {projects.BLOCKED} (a command on it did not finish)")
    if not restored.known(vm):
        raise ProjectError(f"'{name}' {WAITS_WHY}")
    slots = projects.lead_slots(tags)
    if projects.LEAD not in tags or len(slots) != 1:
        raise ProjectError(f"'{name}' does not wear {projects.LEAD} and one slot's lead badge: "
                           f"--lead-existing re-enters a lead that already wears them (a 1.x "
                           f"project's lead); make a new lead with --lead-template, --lead-clone "
                           f"or --lead-promote")
    if projects.model_slots(tags) or projects.member_slots(tags):
        raise ProjectError(f"'{name}' also wears a model or member badge")
    return vm, next(iter(slots))


def _reentered(app, name: str, slot: str, lead: str, sink, model_qube) -> bool:
    """Whether a qube still wearing a badge of `slot` is one a re-entered
    project takes as it is: its lead, a member (in AI space, wearing no other
    slot's badge, a workload neither guarded, held, blocked nor waiting for
    review), the sink the record will name (outside AI space), or its model
    qube. Raises `core.Unreadable` on a read that fails."""
    if name == lead:
        return True
    vm = _vm(app, name)
    tags = _tags(vm)
    parts = {p for t in tags if (p := projects.slot_badge_parts(t))}
    if any(p[1] != slot for p in parts):
        return False
    kinds = {p[0] for p in parts}
    if name == sink:
        return projects.DROP_BOX in tags and core.UMBRELLA not in tags and kinds <= {"dump"}
    if name == model_qube:
        return kinds <= {"model"}
    # A member as every create path makes one: a workload (a project proxy
    # included) in AI space, managed, neither held nor blocked, and known
    # (no copy waiting for review).
    return (core.UMBRELLA in tags and kinds == {"proj"} and projects.DROP_BOX not in tags
            and not tags & {core.GUARDED, core.QUARANTINE, projects.BLOCKED}
            and _workload(vm, proxy_ok=True) and restored.known(vm))


def _label_name(vm) -> str:
    """A qube's label colour, by name."""
    label = vm.label
    return str(getattr(label, "name", label))


def _lead_template(app, name):
    """A fresh lead's template: a TemplateVM in AI space. A guarded one is the
    stronger choice, since the hub cannot edit it."""
    vm = _vm(app, name)
    if vm is None or core.UMBRELLA not in _read_tags(vm):
        raise ProjectError(f"no TemplateVM named '{name}' in AI space: a lead is built on one "
                           f"qmcp owns (clone one of yours in dom0, then adopt the clone and "
                           f"qmcp guard it)")
    if core.klass_of(vm) != "TemplateVM":
        raise ProjectError(f"'{name}' is not a TemplateVM")
    if why := _unreviewed(vm):
        raise ProjectError(f"'{name}' {why}")
    return vm


def _unreviewed(vm) -> str | None:
    """`HELD_WHY` for a qube held for review, `WAITS_WHY` for one in scope
    whose label is not its own (the gate's next pass holds it), else None.
    Whatever is built on such a template now would escape that review: a fresh
    or cloned lead, a standalone copy, a dump sink."""
    tags = _read_tags(vm)
    if _held(tags):
        return HELD_WHY
    if restored.in_scope(tags) and not restored.known(vm):
        return WAITS_WHY
    return None


def _badges_of_slot(app, slot: str) -> tuple:
    """(every qube still wearing a badge of `slot`, every qube whose tags
    cannot be read): either keeps the slot from being reused."""
    out, unread = [], []
    for vm in app.domains:
        try:
            tags = _tags(vm)
        except core.Gone:
            continue
        except core.Unreadable:
            unread.append(vm.name)
            continue
        if any((p := projects.slot_badge_parts(t)) and p[1] == slot for t in tags):
            out.append(vm.name)
    return out, unread


def _removal_order(tag: str) -> tuple:
    """Badges come off in this order, and go on in the reverse: first the
    badges the rulebook routes on (`qmcp-lead-pNN` alone gives root exec
    into a slot's members, `qmcp-proj-pNN` makes a qube reachable from its
    lead), then the umbrella, then the rest. A failure part-way then leaves a
    qube with less authority than the command meant, never more.

    1.x's window badges (`qmcp-open`, `qmcp-open-fw`) grant nothing under
    this policy, but a 1.x policy file routed on them without asking for the
    umbrella, so they still come off with the routed group, before it; the
    test suite pins it."""
    if projects.slot_badge_parts(tag) is not None or tag in (core.OPEN, core.OPEN_FW, core.PROXY):
        # `qmcp-proxy` too: left alone outside AI space it would exempt
        # nothing (`core.proxy_form`), but it goes with the slot it names.
        return (0, tag)
    return (1, tag) if tag == core.UMBRELLA else (2, tag)


def _proxy_clients(app, name) -> list:
    """The qubes whose network is `name`; one whose network does not read is
    named as such, never taken for none."""
    out = []
    for other in app.domains:
        try:
            if _netvm(other) == name:
                out.append(other.name)
        except NetvmUnreadable:
            out.append(f"{other.name} (network unreadable)")
    return sorted(out)


def _off_a_proxy(vm, name) -> tuple:
    """Clear the qube's network, read back, when it is a project proxy.
    (what it did, the problem it met), each a sentence for the report or None."""
    unread = (None, "its network could not be read: make sure it is not on a project proxy "
                    "(qmcp check names one)")
    try:
        ref = vm.netvm
    except Exception:
        return unread
    if ref is None:
        return None, None
    try:
        tags = _tags(ref)
    except core.Gone:
        return None, None           # out of sight: no project proxy, which is in scope
    except core.Unreadable:
        return unread
    if core.PROXY not in tags:
        return None, None
    try:
        vm.netvm = None
        if _netvm(vm) is not None:
            raise NetvmUnreadable(name)
    except Exception:
        return None, (f"its network {ref.name}, a project proxy, could not be cleared: clear "
                      f"it (qvm-prefs {name} netvm '')")
    return f"its network {ref.name}, a project proxy, was cleared", None


HELD_WHY = "is held for your review: it came back from a backup or was copied by hand (qmcp restored)"
#: The same, for one the gate's next pass will hold: its label is not its own.
WAITS_WHY = (f"waits for your review: its {core.ID_FEATURE} label is not its own, so it came back from a "
             "backup or was copied by hand (qmcp restored)")


def _held(tags) -> bool:
    return core.QUARANTINE in tags


def _set_tags(vm, add=(), remove=(), label: bool = True):
    """Remove, then add, each in authority order (see `_removal_order`),
    then read back exactly. Before any badge goes on, a qube with no `qmcp-id`
    label gets one (`qmcp.restored`); one whose label names another qube's UUID
    is refused, since it came back from a backup or a copy and waits for review.
    `label` False: a new dump sink, which the restore check never judges."""
    if add and label:
        restored.require_label(vm)
    for t in sorted(remove, key=_removal_order):
        vm.tags.discard(t)
    for t in sorted(add, key=_removal_order, reverse=True):
        vm.tags.add(t)
    tags = _tags(vm)
    if not set(add) <= tags or tags & set(remove):
        raise RuntimeError("tags did not read back as set")


def _not_removed(report, slot: str, name: str, err: str) -> None:
    report.fail(f"{slot}: NOT removed: {err}; if it still runs, kill it by hand (qvm-kill {name})")


def _remove_qube(app, name) -> str:
    """Kill and remove a qube; '' when it is gone, else why not."""
    import time
    try:
        vm = _vm(app, name)
    except core.Unreadable:
        return f"{name}: cannot be looked up"
    if vm is None:
        return ""
    try:
        if _safe(vm.get_power_state, "unknown") != "Halted":
            try:
                vm.kill()
            except Exception:
                pass                # not running after all; the remove below decides
        deadline = time.monotonic() + HALT_WAIT_S
        # "NA": qubesadmin's answer for a qube it cannot read, one qubesd removed
        # when it was killed included; the remove below decides, as for any.
        while _safe(vm.get_power_state, "unknown") not in ("Halted", "NA", None) \
                and time.monotonic() < deadline:
            time.sleep(0.5)
        if name in app.domains:
            del app.domains[name]
    except KeyError:
        pass
    except Exception as e:
        return f"{name}: {type(e).__name__}"
    try:
        gone = _vm(app, name) is None
    except core.Unreadable:
        return f"{name}: cannot be looked up, so not known to be removed"
    if not gone:
        return f"{name}: still present"
    # Removed: its lock files go too, each under its own lock, never waited
    # for (`core.retire_qube_locks`); one in use is left until a reboot.
    core.retire_qube_locks(name)
    return ""


def _remove_qube_locked(app, name, lock=None) -> str:
    """`_remove_qube` of a lead or a member under the qube's lock, which the
    services hold from their check to their effect, so a hub's start admitted
    between the kill and the remove cannot leave it running. Goes on without
    the lock when it is held past the wait (a removal only takes authority
    away), and then, if the qube is still there, waits for the lock once more
    and kills and removes it again. `lock`: the qube's lock, already held by
    the caller (`_demote_lead`'s `keep`), which this lets go."""
    if not core.valid_qube_name(name):
        return _remove_qube(app, name)
    if lock is None:
        lock = core.qube_lock(name, must=False)
        try:
            held = lock.__enter__()
        except core.Refusal:
            held = False
    else:
        held = lock.fd is not None
    try:
        err = _remove_qube(app, name)
        if held and not err:
            # Its lock file goes under the lock this holds (`_remove_qube`
            # could only try it free, and it was not).
            core.retire_qube_locks(name, held=(lock.fd,))
    finally:
        if held:
            lock.__exit__(None, None, None)
    if err and not held:
        late = core.qube_lock(name, must=False)
        try:
            got = late.__enter__()
        except core.Refusal:
            got = False
        try:
            if got:
                err = _remove_qube(app, name)
                if not err:
                    core.retire_qube_locks(name, held=(late.fd,))
        finally:
            if got:
                late.__exit__(None, None, None)
    return err


def _plan_lead(app, space: str, source: str, origin: str, lead_netvm, name=None,
               freed: str | None = None, model=None, lead_class: str = "appvm") -> str:
    """Everything about a new lead that can be checked without changing
    anything; returns the name it will have. `freed` is a name that will be
    free by the time the lead is made (an old lead that is removed first).
    `lead_class` "standalone" makes a fresh lead from a template a
    StandaloneVM; a clone or a promoted lead keeps its source's class."""
    if lead_class not in LEAD_CLASSES:
        raise ProjectError(f"the lead's class is one of: {', '.join(LEAD_CLASSES)}")
    if lead_class != "appvm" and source != "template":
        raise ProjectError("--lead-class standalone goes with --lead-template: a cloned, "
                           "promoted or re-entered lead keeps the class of the qube it comes "
                           "from")
    if source == "template":
        _lead_template(app, origin)
    elif source == "existing":
        src, _ = _existing_lead(app, origin)
        if why := _halted_refusal(src, origin, "into a lead's place"):
            raise ProjectError(why)
        tpl = _template_name(src)
        if tpl and (vm := _vm(app, tpl)) is not None and (why := _unreviewed(vm)):
            raise ProjectError(f"the template of {origin}, '{tpl}', {why}")
    elif source in ("clone", "promote"):
        src = _hubs_own_qube(app, origin, "the lead")
        if source == "promote" and (why := _halted_refusal(src, origin, "into a lead's place")):
            raise ProjectError(why)
        # Its template joins the approved list, which never takes one held or
        # waiting for review.
        tpl = _template_name(_vm(app, origin))
        if tpl and (vm := _vm(app, tpl)) is not None and (why := _unreviewed(vm)):
            raise ProjectError(f"the template of {origin}, '{tpl}', {why}")
    else:
        raise ProjectError(f"unknown lead source '{source}'")
    _lead_rules(app, source, origin, lead_netvm, model)
    if source in ("promote", "existing"):
        return origin
    name = name or f"{space}lead"
    if not name.startswith(space) or birth.name_refusal(name, space):
        raise ProjectError(f"the lead's name must be inside '{space}'")
    if _vm(app, name) is not None and name != freed:
        raise ProjectError(f"'{name}' exists; pass --lead-name for the new lead")
    return name


#: `_undo_lead`'s default: the promoted qube's network was left as it was.
_UNCHANGED = object()


def _make_lead(app, slot: str, source: str, origin: str, name: str, lead_netvm, model=None,
               lead_class: str = "appvm", report=None):
    """Make `name` the lead of `slot`, as planned by `_plan_lead`. Returns
    (name, created, badges the qube had, accepted rules, rules it had, network
    it had) so a later failure can undo exactly. A fresh lead is born on
    `lead_netvm`; a promoted one keeps its network unless given none. A lead
    with a network gets "model endpoint only", written once it wears
    `qmcp-lead`, which already bars the hub's firewall writes, and before its
    slot's lead badge, which the rulebook routes on. Its network is set or
    cleared before that badge too. So a lead never holds the slot's badge with
    a wider firewall or the network it is leaving. On failure it undoes what it
    did (`_undo_lead`: a fresh lead is removed; a promoted one gets back its
    badges, then its rules, then its network), stops at the first step it
    cannot undo, and names it.

    A clone, and a standalone lead made from a template, are built in qmcp-mgmt's
    own order (`birth.create_copy`, `fill_copy`): the new qube is in AI space
    only from its stamp on. What the copy left at its default goes on
    `report`."""
    want = {core.UMBRELLA, projects.LEAD, projects.lead_badge(slot)}
    _, rules = _lead_rules(app, source, origin, lead_netvm, model)
    if source == "existing":
        # It wears its badges already: only its firewall and network change,
        # read again under the locks, and undone exactly on a failure.
        vm, had = _existing_lead(app, origin)
        if had != slot:
            raise ProjectError(f"'{origin}' wears the lead badge of {had}, not {slot}")
        tpl = _template_name(vm)
        if tpl and (tvm := _vm(app, tpl)) is not None and (why := _unreviewed(tvm)):
            raise ProjectError(f"the template of {origin}, '{tpl}', {why}")
        netvm = _lead_network(app, source, origin, lead_netvm)
        old_rules = firewall.read_rules(app, origin) if rules else None
        try:
            old_net = _netvm(vm) if lead_netvm == "none" else _UNCHANGED
        except NetvmUnreadable:
            raise ProjectError(f"the network of '{origin}' cannot be read") from None
        stored = None
        try:
            if rules:
                stored = firewall.write_rules(app, origin, rules)
            if lead_netvm == "none":
                vm.netvm = None
            if _netvm(vm) != netvm:
                raise RuntimeError("the lead's network did not read back")
            if _halted_refusal(vm, origin, "into a lead's place"):
                raise ProjectError(f"'{origin}' started while it was re-entered as the lead; "
                                   f"shut it down (qvm-shutdown {origin}), then run this again")
        except Exception as e:
            err = _undo_existing(app, origin, old_rules, old_net)
            if err:
                raise ProjectError(f"re-entering the lead failed ({type(e).__name__}) and undoing "
                                   f"it did not finish: {err}") from e
            raise
        return origin, False, None, stored, old_rules, old_net
    if source == "promote":
        vm = _hubs_own_qube(app, origin, "a promoted lead")
        # Its template joins the approved list: read again under the locks, as
        # a clone's is (the plan read it before an old lead went).
        tpl = _template_name(vm)
        if tpl and (tvm := _vm(app, tpl)) is not None and (why := _unreviewed(tvm)):
            raise ProjectError(f"the template of {origin}, '{tpl}', {why}")
        netvm = _lead_network(app, source, origin, lead_netvm)
        before = {projects.member_badge(s) for s in projects.member_slots(_tags(vm))}
        old_rules = firewall.read_rules(app, origin) if rules else None
        try:
            old_net = _netvm(vm) if lead_netvm == "none" else _UNCHANGED
        except NetvmUnreadable:
            raise ProjectError(f"the network of '{origin}' cannot be read") from None
        stored = None
        try:
            # `qmcp-lead` first: it grants nothing alone (the services refuse a
            # lead without its record, and the slot lines need the slot's
            # badge), and the rulebook denies the hub any firewall write to a
            # qube wearing it (A8). A hub write admitted just before is
            # overwritten if it lands first, fails the read-back below if it
            # lands between the write and the read-back, and shows in
            # `qmcp check` if it lands later.
            _set_tags(vm, add={projects.LEAD})
            if rules:
                stored = firewall.write_rules(app, origin, rules)
            if lead_netvm == "none":
                vm.netvm = None
            if _netvm(vm) != netvm:
                raise RuntimeError("the lead's network did not read back")
            # Out of its slot, then the slot's lead badge: never both at once.
            _set_tags(vm, remove=before)
            _set_tags(vm, add=want)
            # A start that landed since the read above (one the hub's command
            # into it wakes, which takes no lock) is undone with the rest.
            if _halted_refusal(vm, origin, "into a lead's place"):
                raise ProjectError(f"'{origin}' started while it was made the lead, so it was "
                                   f"given back its place; what this command did before, an "
                                   f"old lead's removal or demotion included, stays done; shut it "
                                   f"down (qvm-shutdown {origin}), then give the project its lead "
                                   f"again")
        except Exception as e:
            err = _undo_lead(app, origin, False, slot, before, old_rules, old_net)
            if err:
                raise ProjectError(f"making the lead failed ({type(e).__name__}) and undoing it "
                                   f"did not finish: {err}") from e
            raise
        return origin, False, before, stored, old_rules, old_net
    netvm = _check_lead_netvm(app, lead_netvm)
    standalone = source == "template" and lead_class == "standalone"
    if source == "template":
        src = _lead_template(app, origin)
    else:
        src = _hubs_own_qube(app, origin, "a lead's clone source")
        # Again under the locks: the plan read it before an old lead went.
        tpl = _template_name(src)
        if tpl and (tvm := _vm(app, tpl)) is not None and (why := _unreviewed(tvm)):
            raise ProjectError(f"the template of {origin}, '{tpl}', {why}")
    copied = standalone or source == "clone"
    # Read before the create: a restriction its template or source wears
    # (`anon-vm`) must reach the lead. A template-based AppVM gets it from
    # Whonix's own addon as well; a standalone has no template for that.
    restrictions = {t for t in _tags(src) if birth.is_restriction(t)}
    if standalone:
        vm = birth.create_copy(app, src, name, "StandaloneVM", LEAD_LABEL, standalone=True)
    elif copied:
        vm = birth.create_copy(app, src, name, core.klass_of(src), _label_name(src))
    else:
        vm = app.add_new_vm("AppVM", name, LEAD_LABEL, template=origin)
    stored = None
    try:
        if copied:
            left = birth.fill_copy(app, vm, src, standalone=standalone)
            if left and report is not None:
                report.append(f"{slot}: {name} is a copy of {src.name}; not copied, left at "
                              f"its default: {', '.join(left)}")
        # Its network and default disposable template are set and read back
        # while it is still outside AI space: no start of it in between boots
        # it on Qubes' default network.
        vm.netvm = netvm
        vm.default_dispvm = None
        if _netvm(vm) != netvm or core.default_dispvm_of(vm) is not None:
            raise RuntimeError("the lead's network did not read back")
        # Its own label, never its source's.
        restored.label(vm)
        io = birth.TagIO.for_vm(vm)
        birth.stamp(io, _tags(vm) | restrictions, None, frozenset(), finish=False)
        # `qmcp-lead` before the rules (see promote above), the slot's badge,
        # then the birth block off last.
        _set_tags(vm, add={projects.LEAD})
        if rules:
            stored = firewall.write_rules(app, name, rules)
        _set_tags(vm, add=want)
        birth.done(io)
    except Exception as e:
        err = _remove_qube(app, name)
        if err:
            raise ProjectError(f"making the lead failed ({type(e).__name__}) and the new qube "
                               f"could not be removed: {err}") from e
        raise
    return name, True, set(), stored, None, _UNCHANGED


def _undo_existing(app, lead: str, old_rules, old_net) -> str:
    """Give a re-entered lead back its firewall and network; its badges were
    never touched. '' when undone, else why not."""
    if old_rules is not None:
        try:
            firewall.restore_rules(app, lead, old_rules)
        except Exception as e:
            return f"{lead}: firewall {type(e).__name__}"
    if old_net is not _UNCHANGED:
        try:
            vm = _vm(app, lead)
            vm.netvm = old_net
            if _netvm(vm) != old_net:
                raise RuntimeError("did not read back")
        except Exception as e:
            return f"{lead}: network {type(e).__name__}"
    return ""


def _undo_lead(app, lead: str, fresh: bool, slot: str, before=frozenset(),
               old_rules=None, old_net=_UNCHANGED) -> str:
    """Undo `_make_lead`: remove a lead it made; give a promoted one back
    exactly the badges it had, removing first, so a failure never leaves a
    qube with more authority than before, then its old firewall, then the
    network it had if it was cleared. A re-entered lead (`before` None) keeps
    its badges. '' when undone, else why not."""
    if fresh:
        return _remove_qube(app, lead)
    if before is None:
        return _undo_existing(app, lead, old_rules, old_net)
    try:
        vm = _vm(app, lead)
    except core.Unreadable:
        return f"{lead}: cannot be looked up"
    if vm is not None:
        try:
            _set_tags(vm, remove={projects.LEAD, projects.lead_badge(slot)})
            _set_tags(vm, add=set(before))
        except Exception as e:
            return f"{lead}: badges {type(e).__name__}"
        if old_rules is not None:
            try:
                firewall.restore_rules(app, lead, old_rules)
            except Exception as e:
                return f"{lead}: firewall {type(e).__name__}"
        if old_net is not _UNCHANGED:
            try:
                vm.netvm = old_net
                if _netvm(vm) != old_net:
                    raise RuntimeError("did not read back")
            except Exception as e:
                return f"{lead}: network {type(e).__name__}"
    return ""


def _refuse_held_lead(app, p) -> None:
    """A lead change or removal refuses, before it changes anything, while the
    recorded lead is held for review: accepting or rejecting it comes first."""
    vm = _vm(app, p.lead) if p.lead else None
    if vm is not None and _held(_tags(vm)):
        raise ProjectError(f"the lead {p.lead} {HELD_WHY}: accept or reject it first")


def _recorded_lead(app, p):
    """The project's recorded lead, only while it wears the slot's lead badge.
    A recorded name whose qube was removed by hand may since name another qube,
    which must be left alone. A lookup or tag read that fails raises: a lead it
    cannot read is never taken for one that does not wear the badge."""
    vm = _vm(app, p.lead) if p.lead else None
    if vm is None or projects.lead_badge(p.slot) not in _tags(vm):
        return None
    return vm


def _demote_lead(app, p, report: list, removing: bool = False, keep=None) -> bool:
    """Take the lead's authority first: its badges, which the rulebook routes on
    and the services require. Then a kill, read back. A recorded name whose
    qube does not wear the slot's lead badge is left alone and reported as a
    failure: what that qube is, the operator decides. A recorded name with no
    qube is noted. True when it demoted the recorded lead. `removing`: the
    caller removes the qube once the record is saved, and that removal's
    result says whether it is gone.

    Under the lead's own lock, as a revoke, so a call of the hub's on the
    lead that is past its check lands first; and holding the lead's acting
    lock (`core.drain_caller`), so every call of the lead's own that is past
    its check has finished before a badge comes off, and one that reaches its
    check meanwhile is refused once they are off. A create of the lead's
    waits for the create lock, which this command holds, and is then refused.
    Only when the wait runs out can a call of the lead's finish after this
    command: one still running then, or one that reaches its check before the
    badges come off, each checked while the lead still had them; the report
    says the wait ran out.

    `keep`: a list; when the lead's lock is had, it is not let go but
    appended there, for the caller to remove the qube under it and then let
    it go, so no call lands between the kill and the remove."""
    vm = _vm(app, p.lead) if p.lead else None
    if vm is None:
        if p.lead:
            report.append(f"{p.slot}: no qube is named {p.lead} now")
        return False
    if projects.lead_badge(p.slot) not in _tags(vm):
        if removing:
            report.fail(f"{p.slot}: {p.lead} does not wear {p.slot}'s lead badge, so it was not "
                        f"demoted or killed; if it is the old lead and still there after this "
                        f"command, remove it by hand")
        else:
            report.fail(f"{p.slot}: {p.lead} does not wear {p.slot}'s lead badge, so it was not "
                        f"demoted, killed or kept as a worker; if it is the old lead, take its "
                        f"lead badges off by hand and move it in (qmcp project move {p.lead} "
                        f"{p.label})")
        return False
    lock = core.qube_lock(p.lead, must=False)
    try:
        held = lock.__enter__()
    except core.Refusal:
        held = False
    try:
        drained, opened = None, True
        try:
            drained = core.drain_caller(p.lead)
        except OSError as e:
            opened = False
            report.append(f"{p.slot}: {p.lead}'s acting lock could not be opened "
                          f"({type(e).__name__}), so its calls in flight were not waited for")
        try:
            _demote_and_kill(vm, p, report, removing)
            # Its badges are off, so it is no principal: its lock files go,
            # under the acting lock still held (`core.retire_caller`). Never
            # a failure of the command: a file left grants nothing.
            left = None
            if drained is not None:
                try:
                    left = core.retire_caller(p.lead, drained)
                except Exception as e:
                    left = [(os.path.join(core.RUN_DIR, "calls", p.lead), type(e).__name__)]
        finally:
            if drained is not None:
                os.close(drained)
        if drained is None and opened:
            report.append(f"{p.slot}: a call {p.lead} had started was still running after "
                          f"{core.OPERATOR_WAIT_S:.0f} s; it was checked while {p.lead} was the "
                          f"lead, and may finish after this command")
        if drained is None or left:
            report.append(f"{p.slot}: {p.lead}'s lock files under "
                          f"{os.path.join(core.RUN_DIR, 'calls')} were "
                          + ("left, since its acting lock was not had" if drained is None else
                             "not all removed: " + ", ".join(f"{os.path.basename(f)} ({why})"
                                                             for f, why in left))
                          + "; they grant nothing, and a reboot clears them")
    finally:
        if held and keep is not None:
            keep.append(lock)
        else:
            lock.__exit__(None, None, None)
    if not held:
        # A call of the hub's on the lead held its lock past the wait: once it
        # has finished, a start it made is killed again.
        late = core.qube_lock(p.lead, must=False)
        try:
            got = late.__enter__()
        except core.Refusal:
            got = False
        try:
            msg = _settle_kill(app, p.lead) if got else UNLOCKED
            if msg:
                report.append(f"{p.slot}: {p.lead}{msg}")
        except RoleError as e:
            report.fail(f"{p.slot}: {e}")
        finally:
            late.__exit__(None, None, None)
    return True


def _demote_and_kill(vm, p, report: list, removing: bool) -> None:
    try:
        _set_tags(vm, remove={projects.LEAD, projects.lead_badge(p.slot)})
        report.append(f"{p.slot}: {p.lead} is no longer the lead")
    except core.Unreadable as e:
        # The removes went through; only their read-back failed. The kill and
        # the record must not wait on a read: a lead left running unrecorded
        # would keep its network and lose A8's guard on its firewall.
        report.fail(f"{p.slot}: {p.lead}'s lead badges were taken off, but {e}; qmcp check "
                    f"shows whether any is left")
    except Exception:
        # A badge that did not come off stops the command, but not before the
        # kill: what the lead runs must not outlive a demotion that failed.
        _kill_if_running(vm)
        raise
    done = _kill_if_running(vm)
    if done in ("halted", "killed"):
        return
    if removing:
        report.append(f"{p.slot}: kill of {p.lead} failed ({done}); its removal, once the "
                      f"record is saved, tries again")
    else:
        report.fail(f"{p.slot}: kill of {p.lead} failed ({done}): it no longer acts as the "
                    f"lead, but it may still be running; if it is, kill it by hand "
                    f"(qvm-kill {p.lead})")


def create_project(app, label: str | None, lead_source: str, lead_origin: str, templates=(),
                   networks=(), quota=None, lead_netvm=None, dump: bool = False,
                   lead_name: str | None = None, model: str | None = None,
                   model_qube: str | None = None, lead_class: str = "appvm") -> list:
    """Make a project; returns the report lines. The record is written last, so
    the lead is no principal until everything else is in place. With
    `model_qube` the lead has no network, and the qube becomes the project's
    model qube once the project is recorded (`_set_model_qube`).
    `lead_class` "standalone" makes a lead from a template a StandaloneVM."""
    return _run(_create_promoting, app, label, lead_source, lead_origin, templates, networks,
                quota, lead_netvm, dump, lead_name, model, model_qube, lead_class)


def _create_promoting(report, app, label, lead_source, lead_origin, *rest):
    """`_create_project`, holding a promoted or re-entered qube's lock from before its plan to
    the end, as a lead change does (`_lock_promoted`)."""
    promoted = _lock_promoted(lead_origin) if lead_source in ("promote", "existing") else None
    try:
        return _create_project(report, app, label, lead_source, lead_origin, *rest)
    finally:
        if promoted is not None:
            promoted.__exit__(None, None, None)


def _model_qube_lead_netvm(model, model_qube, lead_netvm):
    """A lead whose model is a qube has no network: the lead network it gets.
    `none` is no model qube, and asks nothing of the lead's network."""
    if model_qube in (None, "none"):
        return lead_netvm
    if model is not None:
        raise ProjectError("say --model HOST:PORT or --model-qube QUBE, not both")
    if lead_netvm not in (None, "none"):
        raise ProjectError("a lead whose model is a qube has no network: drop --lead-netvm "
                           "(or give --lead-netvm none)")
    return "none"


def _unmigrated_lead(app, slot: str, holders) -> str | None:
    """The qube among `holders` that wears `qmcp-lead` and `slot`'s lead
    badge: a slot with no record and such a lead is a 1.x project not yet
    re-entered (`--lead-existing`), never a delete left part-way."""
    for name in holders:
        vm = _vm(app, name)
        if vm is None:
            continue
        try:
            tags = _tags(vm)
        except (core.Gone, core.Unreadable):
            continue
        if projects.LEAD in tags and projects.lead_badge(slot) in tags:
            return name
    return None


def _clean_free_slot(app, free) -> str:
    """The lowest slot with no record and no qube wearing any of its badges.
    A slot whose badges are left stays out of the choice: an un-migrated 1.x
    project waits for `--lead-existing`, a delete left part-way for its finish.
    None is clean: refused, naming the right next step for each, and never the
    delete for a slot that holds a 1.x project (it would remove the members
    the re-entry exists to keep)."""
    waiting = []
    for slot in free:
        leftover, unread = _badges_of_slot(app, slot)
        if unread:
            raise ProjectError(f"cannot read the tags of {', '.join(unread)}, so slot {slot} is "
                               f"not known to be free; try again")
        if not leftover:
            return slot
        waiting.append((slot, leftover))
    steps = []
    for slot, leftover in waiting:
        lead = _unmigrated_lead(app, slot, leftover)
        if lead is not None:
            steps.append(f"slot {slot} holds a project with no record, led by {lead} (a 1.x "
                         f"project not yet re-entered): re-enter it with qmcp project create "
                         f"LABEL --lead-existing {lead}")
        else:
            steps.append(f"slot {slot} still has badges on {', '.join(leftover)}; finish with: "
                         f"qmcp project delete {slot} --yes")
    raise ProjectError("no free slot is clean: " + "; ".join(steps))


def _create_project(report, app, label, lead_source, lead_origin, templates, networks, quota,
                    lead_netvm, dump, lead_name, model=None, model_qube=None, lead_class="appvm"):
    prefix = birth.read_name_prefix()
    if model_qube == "none":
        model_qube = None
    lead_netvm = _model_qube_lead_netvm(model, model_qube, lead_netvm)
    records = _load_records()
    err = projects.label_refusal(label)
    if err:
        raise ProjectError(err)
    space = f"{prefix}{label}-"
    quota = _quota(quota)
    if projects.by_label(records, label):
        raise ProjectError(f"label '{label}' is taken")
    sink = names.sink_name(label) if dump else None
    reenter = lead_source == "existing"
    if reenter:
        # The slot is the one its lead's badge names; the qubes that still
        # wear that slot's badges are the project's, as they are.
        _, slot = _existing_lead(app, lead_origin)
        named = [f"{q.slot} ('{q.label}')" for q in records.values()
                 if lead_origin in (q.lead, q.dump, q.model_qube)]
        if named:
            raise ProjectError(f"'{lead_origin}' is named by the record of {', '.join(named)}")
        if slot in records:
            raise ProjectError(f"slot {slot}, whose lead badge {lead_origin} wears, has a record "
                               f"('{records[slot].label}')")
    else:
        free = projects.free_slots(records)
        if not free:
            raise ProjectError("all 15 project slots are in use")
        slot = _clean_free_slot(app, free)
    leftover, unread = _badges_of_slot(app, slot)
    kept = []
    if reenter and unread:
        # Never the delete advice below: on a slot with no record it removes
        # the members a re-entry exists to keep.
        raise ProjectError(f"cannot read the tags of {', '.join(unread)}, so the qubes of slot "
                           f"{slot} are not known; try again")
    if reenter:
        mq = None if model_qube in (None, "none") else model_qube
        kept = [n for n in leftover if _reentered(app, n, slot, lead_origin, sink, mq)]
        leftover = [n for n in leftover if n not in kept]
        if leftover:
            raise ProjectError(f"slot {slot} has badges on {', '.join(leftover)}, which this "
                               f"project would not take as they are (a sink takes --dump and "
                               f"its usual name, a model qube --model-qube); take them off in "
                               f"dom0 first, or name them")
    if leftover:
        raise ProjectError(f"slot {slot} still has badges on {', '.join(leftover)}; "
                           f"finish with: qmcp project delete {slot} --yes")
    if unread:
        raise ProjectError(f"cannot read the tags of {', '.join(unread)}, so slot {slot} is not "
                           f"known to be free; try again")
    squatters = [vm.name for vm in app.domains if vm.name.startswith(space)
                 and vm.name not in kept]
    if squatters:
        raise ProjectError(f"qubes already sit in '{space}': {', '.join(squatters)}")
    keep_sink = bool(sink) and sink in kept
    if sink and not keep_sink and (sink.startswith(prefix) or not core.valid_qube_name(sink)
                                   or _vm(app, sink) is not None):
        raise ProjectError(f"the dump sink '{sink}' would be inside '{prefix}', is no qube name, "
                           f"or exists")
    # The sink's template (Qubes' default) is known only once qubesd has built
    # the sink on it: qmcp-mgmt reads no global setting. `_make_sink` judges
    # it then, after the lead, which a refusal undoes.
    name = _plan_lead(app, space, lead_source, lead_origin, lead_netvm, lead_name, model=model,
                      lead_class=lead_class)
    model, _ = _lead_rules(app, lead_source, lead_origin, lead_netvm, model)
    lead_tpl = lead_origin if lead_source == "template" else _template_name(_vm(app, lead_origin))
    tpls = list(templates)
    if lead_tpl and (vm := _vm(app, lead_tpl)) is not None and _approvable_quiet(vm):
        tpls.insert(0, lead_tpl)
    tpls = _check_templates(app, tpls)
    nets = _check_networks(app, networks)
    new = projects.Project(slot, label, None, tpls, nets, quota, sink, model, None)
    if model_qube is not None:
        if lead_source == "promote" and model_qube == lead_origin:
            raise ProjectError(f"'{model_qube}' cannot be both the lead and its model qube")
        _plan_model_qube(app, slot, model_qube)
    if keep_sink:
        report.append(f"{slot}: dump sink {sink} kept as it is")
    elif sink:
        # First: its template (Qubes' default) is judged only once qubesd has
        # built it, and a refusal then leaves nothing else made.
        _make_sink(app, slot, sink)
        report.append(f"{slot}: dump sink {sink} created (no network)")
    try:
        lead, fresh, before, stored, old_rules, old_net = _make_lead(
            app, slot, lead_source, lead_origin, name, lead_netvm, model, lead_class, report)
    except Exception:
        left = _undo_sink(app, slot, sink) if sink and not keep_sink else ""
        if left:
            report.fail(f"{slot}: NOT undone: {left}")
        raise
    report.append(f"{slot}: lead {lead} ("
                  f"{'created' if fresh else 're-entered' if reenter else 'promoted'})"
                  + (f", firewall: {firewall.endpoint_summary(model)}" if stored else ""))
    try:
        new.lead = lead
        new.lead_firewall = None if stored is None else tuple(stored)
        records[slot] = new
        projects.save(records)
    except Exception:
        left = [err for err in ((_undo_sink(app, slot, sink) if sink and not keep_sink else ""),
                                _undo_lead(app, lead, fresh, slot, before, old_rules,
                                           old_net)) if err]
        if left:
            report.fail(f"{slot}: NOT undone: {'; '.join(left)}")
        else:
            report.append(f"{slot}: undone")
        raise
    report.append(f"{slot}: project '{label}' recorded; workers are named {space}*"
                  + (f"; kept as they are: {', '.join(sorted(set(kept) - {lead}))}"
                     if reenter and set(kept) - {lead} else ""))
    if model_qube is not None:
        _set_model_qube(report, app, records, records[slot], model_qube)


def _sink_template_refusal(tpl) -> None:
    """Refuse the template a dump sink was built on (Qubes' default) when it
    is held or waits for review: a sink built on it would escape that review.
    `tpl` is None for a template outside scope, the operator's, which no
    review covers."""
    if tpl is None:
        return
    if why := _unreviewed(tpl):
        raise ProjectError(f"Qubes' default template, '{tpl.name}', which the dump sink is built "
                           f"on, {why}")


def _sink_default_name(p) -> str:
    return names.sink_name(p.label)


def _sink_badged(tags) -> bool:
    """Wears a slot's dump badge: the last badge a sink is given."""
    return any(t.startswith(projects.DUMP_PREFIX) for t in tags)


def _make_sink(app, slot: str, name: str):
    """A fresh drop box: ai-dump + the slot's dump badge, no network, outside AI
    space."""
    vm = _vm(app, name)
    if vm is not None:
        if "-dump" in name and not _sink_badged(_read_tags(vm)):
            raise ProjectError(f"'{name}' exists and wears no dump badge: a qmcp project dump "
                               f"that did not finish? Look at it in dom0 before anything else "
                               f"(it may be another qmcp instance's or yours); remove it there "
                               f"only if it is that leftover, then run this again; a dump sink "
                               f"is always a fresh qube")
        raise ProjectError(f"'{name}' exists; a dump sink is always a fresh qube")
    # No template given: qubesd builds it on Qubes' default template, which
    # qmcp-mgmt may not read (no global setting is), and refuses when there is
    # none.
    try:
        vm = app.add_new_vm("AppVM", name, SINK_LABEL)
    except Exception as e:
        raise ProjectError(f"the dump sink {name} could not be created ({type(e).__name__}): "
                           f"does Qubes have a default template, or is there a qube of that "
                           f"name out of qmcp's sight? Look at it in dom0 (qvm-tags {name} "
                           f"list): one a failed create left wears {projects.DROP_BOX} and "
                           f"{core.AI_MARKER} and nothing else, and goes with qvm-remove {name}; "
                           f"any other is yours or another instance's, so keep it") from None
    try:
        # Its template, read on the new qube, judged before anything else:
        # in scope it may be held or wait for review; outside, the operator's.
        tname = _ref_name(core.template_of(vm))
        _sink_template_refusal(_vm(app, tname) if tname else None)
        # No network before any badge: a sink is never on Qubes' default one.
        vm.netvm = None
        vm.default_dispvm = None
        if _netvm(vm) is not None or core.default_dispvm_of(vm) is not None:
            raise RuntimeError("the sink's network or default disposable template did not "
                               "read back as none")
        # No qmcp-id label: a sink is outside qmcp-mgmt's scope once badged,
        # and the restore check never judges one.
        # `ai-dump` last: from it on the policy lets qmcp-mgmt only read the
        # sink and take its slot badge and `qmcp-birth` off, never remove it,
        # so a failure before it is still rolled back. It keeps `qmcp-birth`:
        # qmcp-mgmt sees it, and a project delete can strip its badge.
        _set_tags(vm, add={projects.dump_badge(slot)}, label=False)
        _set_tags(vm, add={projects.DROP_BOX}, label=False)
    except Exception as e:
        err = _remove_qube(app, name)
        if err:
            raise ProjectError(f"the dump sink {name} failed ({type(e).__name__}) and could not be "
                               f"removed ({err}): qmcp-mgmt never removes a drop box; in dom0, "
                               f"qvm-remove {name}") from e
        raise
    return name


def _undo_sink(app, slot: str, name: str) -> str:
    """Roll back a finished sink that holds nothing yet: qmcp-mgmt never
    removes a drop box (the policy refuses it), so it takes the slot's dump
    badge and `qmcp-birth` off, which leaves the sink out of its sight and
    copied into by no one, and names the operator's step. Returns that step,
    in words, for the report, or '' when the sink is already gone."""
    try:
        vm = _vm(app, name)
    except core.Unreadable as e:
        return (f"the dump sink {name} could not be looked up ({e}): it may still wear {slot}'s "
                f"badge; in dom0, qvm-remove {name}")
    if vm is None:
        return (f"the empty dump sink {name} may be left, out of qmcp's sight: in dom0, if it "
                f"exists, qvm-remove {name}")
    badge_off = False
    try:
        _set_tags(vm, remove={projects.dump_badge(slot)}, label=False)
        badge_off = True
        vm.tags.discard(core.BIRTH_TAG)
        try:
            if core.BIRTH_TAG in core.tags_of(vm):
                raise RuntimeError(f"{core.BIRTH_TAG} did not come off")
        except core.Gone:
            pass            # out of sight now: what taking qmcp-birth off does
    except core.Gone:
        return ""
    except Exception as e:
        if badge_off:
            return (f"the dump sink {name} lost {slot}'s badge but keeps {core.BIRTH_TAG} "
                    f"({type(e).__name__}), so it stays in qmcp's sight: in dom0, "
                    f"qvm-remove {name}")
        return (f"the dump sink {name} is left with {slot}'s badge ({type(e).__name__}): "
                f"in dom0, qvm-remove {name}")
    return (f"the empty dump sink {name} is left, out of qmcp's sight: in dom0, "
            f"qvm-remove {name}")


def remove_lead(app, key: str) -> list:
    """The project stays and its workers are untouched; the lead is removed."""
    return _run(_remove_lead, app, key)


def _remove_lead(report, app, key):
    records = _load_records()
    p = _project(records, key)
    if p.lead is None:
        raise ProjectError(f"project '{p.label}' has no lead")
    _refuse_held_lead(app, p)
    kept = []
    try:
        ours = _demote_lead(app, p, report, removing=True, keep=kept)
        # The accepted rules were the removed lead's; the model stays for the next one.
        old, p.lead, p.lead_firewall = p.lead, None, None
        projects.save(records)
        report.append(f"{p.slot}: the record names no lead")
        if ours:
            err = _remove_qube_locked(app, old, kept.pop() if kept else None)
            report.append(f"{p.slot}: removed {old}") if not err else \
                _not_removed(report, p.slot, old, err)
    finally:
        for lock in kept:
            lock.__exit__(None, None, None)


def set_lead(app, key: str, lead_source: str, lead_origin: str, lead_netvm=None,
             keep_old: bool = False, lead_name: str | None = None, model: str | None = None,
             add_old_network: bool = False, model_qube: str | None = None,
             lead_class: str = "appvm") -> list:
    """Give a project a new lead. Everything about the new lead is checked
    before the old one is touched. The old one is removed, or kept as a worker
    of the same project, never as one of the hub's qubes. A kept lead keeps
    its network when the project lists it; otherwise `add_old_network` adds
    it to the list, and without that the old lead loses its network. The new
    lead gets `model`; one with a network and no `model` takes the project's,
    and one with no network leaves the project with no remote model. A
    project's model qube stays for a new lead with no network; `model_qube`
    changes it (a qube: the new lead then has no network; "none": the
    project's model qube is taken away, nothing else); a remote `model`
    takes it away before the old lead is touched. `lead_class` "standalone"
    makes a lead from a template a StandaloneVM."""
    if lead_source == "existing":
        raise ProjectError("--lead-existing re-enters a project with project create; a lead "
                           "change makes a new lead (--lead-template, --lead-clone, "
                           "--lead-promote)")
    return _run(_set_lead, app, key, lead_source, lead_origin, lead_netvm, keep_old, lead_name,
                model, add_old_network, model_qube, lead_class)


def _set_lead(report, app, key, lead_source, lead_origin, lead_netvm, keep_old, lead_name,
              model=None, add_old_network=False, model_qube=None, lead_class="appvm"):
    prefix = birth.read_name_prefix()
    records = _load_records()
    p = _project(records, key)
    # A member being promoted is locked from the plan to the end: a call of
    # the hub's on it that is past its check lands before the plan reads it,
    # and none lands once it is the lead (it grants, so it refuses on a wait).
    promoted = _lock_promoted(lead_origin) if lead_source == "promote" else None
    try:
        _refuse_held_lead(app, p)
        lead_netvm = _model_qube_lead_netvm(model, model_qube, lead_netvm)
        old_vm = _recorded_lead(app, p)
        old_net, disconnect, widened = None, False, None
        if add_old_network and not keep_old:
            raise ProjectError("--add-old-network goes with --keep-old")
        if keep_old and old_vm is not None:
            try:
                old_net = _netvm(old_vm)
            except NetvmUnreadable:
                raise ProjectError(f"the network of the old lead {p.lead} cannot be read") from None
            if old_net is not None and old_net not in p.named_networks():
                if add_old_network:
                    if len(p.networks) >= projects.MAX_NETWORKS:
                        raise ProjectError(f"the project lists {projects.MAX_NETWORKS} networks "
                                           f"already; take one off before adding the old "
                                           f"lead's")
                    # Saved only with the demotion below: a step that fails
                    # before it must not leave the old lead's own network on
                    # the list while it is still the lead.
                    widened = tuple(_check_networks(app, p.networks + (old_net,)))
                else:
                    disconnect = True
        if model is None and _lead_network(app, lead_source, lead_origin, lead_netvm) is not None:
            model = p.model         # the project's model carries over to a new lead with a network
        freed = None if (keep_old or old_vm is None) else p.lead
        if (keep_old and old_vm is not None and lead_source != "promote"
                and (lead_name or f"{p.space(prefix)}lead") == p.lead):
            raise ProjectError(f"the old lead keeps the name {p.lead}; pass --lead-name for the "
                               f"new one")
        name = _plan_lead(app, p.space(prefix), lead_source, lead_origin, lead_netvm, lead_name,
                          freed, model=model, lead_class=lead_class)
        model, _ = _lead_rules(app, lead_source, lead_origin, lead_netvm, model)
        if model_qube not in (None, "none"):
            if lead_source == "promote" and model_qube == lead_origin:
                raise ProjectError(f"'{model_qube}' cannot be both the lead and its model qube")
            _plan_model_qube(app, p.slot, model_qube)
        elif model is not None and p.model_qube is not None:
            _model_badge_holders(app, p.slot)
        kept_networks = p.networks
        try:
            if widened is not None:
                p.networks = widened
            projects.parse(projects.dump_json(records))     # the record as it will be saved
        except projects.ProjectsUnreadable as e:
            raise ProjectError(f"the project's record would not be valid: {e}") from None
        finally:
            p.networks = kept_networks
        if model is not None and p.model_qube is not None:
            # The project's model becomes a remote endpoint: its model qube goes
            # first, before any lead changes, so no lead ever has both.
            _set_model_qube(report, app, records, p, None)
        old = p.lead
        kept = []
        if old is not None:
            try:
                ours = _demote_lead(app, p, report, removing=not keep_old,
                                    keep=None if keep_old else kept)
                # The accepted rules were that lead's; the model stays for the next one.
                p.lead, p.lead_firewall = None, None
                if widened is not None:
                    p.networks = widened
                projects.save(records)
                report.append(f"{p.slot}: the record names no lead now")
                if ours and keep_old:
                    old_vm = _vm(app, old)
                    if disconnect:
                        # Off the network before it joins: never a moment as a worker
                        # on a network its project does not list.
                        old_vm.netvm = None
                        report.append(f"{p.slot}: {old} lost its network ({old_net} is not on the "
                                      f"list)")
                    elif add_old_network and old_net is not None:
                        report.append(f"{p.slot}: {old_net} added to the worker networks")
                    try:
                        _set_tags(old_vm, add={projects.member_badge(p.slot)})
                        report.append(f"{p.slot}: {old} kept as a worker")
                    except core.Unreadable as e:
                        report.fail(f"{p.slot}: {old} was kept as a worker, but {e}")
                elif ours:
                    err = _remove_qube_locked(app, old, kept.pop() if kept else None)
                    report.append(f"{p.slot}: removed {old}") if not err else \
                        _not_removed(report, p.slot, old, err)
            finally:
                for lock in kept:
                    lock.__exit__(None, None, None)
        lead, fresh, before, stored, old_rules, old_net = _make_lead(app, p.slot, lead_source,
                                                                     lead_origin, name, lead_netvm,
                                                                     model, lead_class, report)
        try:
            tpl = lead_origin if lead_source == "template" else _template_name(_vm(app, lead))
            if tpl and tpl not in p.templates and (vm := _vm(app, tpl)) is not None \
                    and approvable_template(vm, _tags(vm)):
                p.templates = p.templates + (tpl,)
        except core.Unreadable as e:
            # The new lead is made: a read here must not leave it unrecorded. Its
            # template stays off the list, one fewer, never one more.
            report.append(f"{p.slot}: {e}, so the lead's template was not added to the "
                          f"approved list")
        p.lead, p.model, p.lead_firewall = lead, model, stored
        try:
            projects.save(records)
        except Exception as e:
            err = _undo_lead(app, lead, fresh, p.slot, before, old_rules, old_net)
            if err:
                report.fail(f"{p.slot}: the new lead NOT undone: {err}")
                raise ProjectError(f"saving the record failed ({type(e).__name__}) and undoing the "
                                   f"new lead did not finish: {err}") from e
            raise
        report.append(f"{p.slot}: lead {lead} ({'created' if fresh else 'promoted'})"
                      + (f", firewall: {firewall.endpoint_summary(model)}" if stored else ""))
        if model_qube is not None:
            _set_model_qube(report, app, records, p, None if model_qube == "none" else model_qube)
    finally:
        if promoted is not None:
            promoted.__exit__(None, None, None)


def _lock_promoted(name):
    if not core.valid_qube_name(name):
        return None                     # the plan refuses it in its own words
    lock = core.qube_lock(name, must=True)
    try:
        lock.__enter__()
    except core.QubeBusy as e:
        raise ProjectError(str(e)) from None
    except core.Refusal as r:
        raise ProjectError(f"'{name}''s lock cannot be taken ({r.payload.get('error')}), so "
                           f"nothing was changed") from None
    return lock


def edit_project(app, key: str, templates=None, networks=None, quota=None) -> list:
    """Replace the approved templates or worker networks, or change the quota.
    Existing workers keep their networks: no network is moved after birth."""
    return _run(_edit_project, app, key, templates, networks, quota)


def _edit_project(report, app, key, templates, networks, quota):
    records = _load_records()
    _apply_edit(report, app, records, _project(records, key), templates, networks, quota)


def _networks_in_use(app, p, gone) -> list:
    """The members of `p` sitting on one of the networks in `gone`; a member
    whose network cannot be read counts as one, and so does a qube whose tags
    cannot be read."""
    out = []
    for vm in app.domains:
        try:
            if not core.is_member(vm, p.slot):
                continue
        except core.Gone:
            continue
        except core.Unreadable:
            out.append(f"{vm.name} (tags unreadable)")
            continue
        try:
            net = _netvm(vm)
        except NetvmUnreadable:
            out.append(f"{vm.name} (network unreadable)")
            continue
        if net is not None and net in gone:
            out.append(f"{vm.name} on {net}")
    return sorted(out)


def _apply_edit(report, app, records, p, templates, networks, quota, added=None):
    """`added`, for an edit that names what it adds and removes: (templates,
    networks) it adds, the only entries checked. An entry it does not name
    stays as recorded even when it no longer qualifies (`qmcp check` reports
    that), so an edit that only takes something off is never refused for
    another entry. Without it, every entry of the new lists is checked."""
    if templates is not None:
        if added is None:
            p.templates = tuple(_check_templates(app, templates))
        else:
            if not templates:
                raise ProjectError("a project needs at least one approved template")
            if added[0]:
                _check_templates(app, added[0])
            p.templates = tuple(templates)
    if networks is not None:
        if added is None:
            new = tuple(_check_networks(app, networks))
        else:
            if not networks:
                raise ProjectError("a project needs at least one worker network (a gateway, "
                                   "or none)")
            if added[1]:
                _check_networks(app, added[1])
            new = tuple(networks)
        in_use = _networks_in_use(app, p, set(p.named_networks()) - set(new))
        if in_use:
            raise ProjectError(f"still in use: {', '.join(in_use)}; remove those workers, or "
                               f"clear their networks, before taking the network off the list")
        p.networks = new
    if quota is not None:
        p.quota = _quota(quota)
    projects.save(records)
    report.append(f"{p.slot}: templates {list(p.templates)}, networks "
                  f"{[n or 'none' for n in p.networks]}, quota {p.quota}")


def edited(p, add_templates=(), remove_templates=(), add_networks=(), remove_networks=(),
           default_network=None, quota=None) -> tuple:
    """A project's (templates, networks, quota) after an edit that says what it
    adds, removes or sets: an accepted proposal's, applied to the record as it
    is then, changing only the entries it names: a later change of the
    operator's to anything else stands. Adding what is there or removing what
    is not changes nothing. `none` is the no-network
    entry; the default network, if given, moves to the front."""
    nets = lambda names: [None if n in (None, "none") else n for n in names]  # noqa: E731
    gone = set(remove_templates)
    templates = [t for t in p.templates if t not in gone]
    templates += [t for t in add_templates if t not in templates]
    gone = set(nets(remove_networks))
    networks = [n for n in p.networks if n not in gone]
    networks += [n for n in nets(add_networks) if n not in networks]
    if default_network is not None:
        first = nets([default_network])[0]
        if first not in networks:
            raise ProjectError(f"the default network {default_network} is not on the list")
        networks.remove(first)
        networks.insert(0, first)
    return templates, networks, p.quota if quota is None else quota


def edit_project_changes(app, key: str, add_templates=(), remove_templates=(), add_networks=(),
                         remove_networks=(), default_network=None, quota=None) -> list:
    """An edit that says what it adds, removes or sets, computed from the record
    under the lock and then checked exactly as `edit_project` checks."""
    return _run(_edit_changes, app, key, add_templates, remove_templates, add_networks,
                remove_networks, default_network, quota)


def _edit_changes(report, app, key, add_templates, remove_templates, add_networks,
                  remove_networks, default_network, quota):
    records = _load_records()
    p = _project(records, key)
    templates, networks, new_quota = edited(p, add_templates, remove_templates, add_networks,
                                            remove_networks, default_network, quota)
    added = ([t for t in templates if t not in p.templates],
             [n for n in networks if n not in p.networks])
    _apply_edit(report, app, records, p,
                templates if tuple(templates) != p.templates else None,
                networks if tuple(networks) != p.networks else None,
                new_quota if new_quota != p.quota else None, added)


def lead_firewall_view(app, records: dict, key: str) -> dict:
    """A project's lead firewall as the operator reads it: the model, the rules
    the operator accepted, and the lead's live rules (None when they cannot be
    read, never an empty list). Reads only."""
    p = _project(records, key)
    live, error = None, None
    if p.lead is not None and _vm(app, p.lead) is not None:
        try:
            live = firewall.read_rules(app, p.lead)
        except Exception as e:
            error = type(e).__name__
    accepted = None if p.lead_firewall is None else list(p.lead_firewall)
    return {"project": p.label, "slot": p.slot, "lead": p.lead, "model": p.model,
            "model_qube": p.model_qube,
            "accepted": accepted, "live": live, "read_error": error,
            "same": live is not None and accepted is not None and live == accepted}


def set_lead_firewall(app, key: str, model: str | None = None, rules=None,
                      accept_current: bool = False, model_qube: str | None = None) -> list:
    """Change a lead's firewall, or accept the rules it has. With `model`, the
    lead's model endpoint changes and its firewall becomes "model endpoint
    only" (for a lead with a network); with `rules`, its firewall becomes
    exactly those rules; with `accept_current`, its live rules become the
    accepted ones and nothing on the qube changes, if they are in qmcp's rule
    format (no comment or expire, at most 32). The record keeps what qubesd
    reads back; a write that does not read back is undone. With `model_qube`,
    a qube: the project's model becomes that self-hosted model qube, and a
    lead with a network loses it (`_set_model_qube`); "none": the project's
    model qube is taken away, and nothing else changes."""
    return _run(_set_lead_firewall, app, key, model, rules, accept_current, model_qube)


def _set_lead_firewall(report, app, key, model, rules, accept_current, model_qube=None):
    if sum(x is not None and x is not False
           for x in (model, rules, accept_current or None, model_qube)) != 1:
        raise ProjectError("say one of --model HOST:PORT, --model-qube QUBE|none, --rule RULE "
                           "(repeatable) or --accept-current")
    records = _load_records()
    p = _project(records, key)
    if model_qube != "none":
        # Taking a model qube away only takes authority, and leaves the lead alone.
        _refuse_held_lead(app, p)
    if model_qube is not None:
        _set_model_qube(report, app, records, p, None if model_qube == "none" else model_qube)
        return
    if p.model_qube is not None and model is None:
        raise ProjectError(f"the model of {p.label} is the qube {p.model_qube}, and its lead has no "
                           f"network, so it has no firewall to set or accept")
    vm = _recorded_lead(app, p)
    if vm is None:
        raise ProjectError(f"project '{p.label}' has no lead wearing its lead badge")
    if accept_current:
        try:
            stored = firewall.read_rules(app, p.lead)
        except UnicodeDecodeError:
            stored = None
        if stored is None or firewall.rules_refusal(stored):
            # Rules set in dom0 may carry a comment or an expiry; the record
            # keeps only qmcp's own rule format.
            raise ProjectError(f"{p.lead}'s live rules are not in the form qmcp records ("
                               f"{'not ASCII' if stored is None else firewall.rules_refusal(stored)}): "
                               f"set them with --rule or --model instead")
        p.lead_firewall = tuple(stored)
        projects.save(records)
        report.append(f"{p.slot}: {p.lead}'s current firewall ({len(stored)} rules) accepted")
        return
    if model is not None:
        try:
            model = firewall.model_text(model)
        except firewall.FirewallError as e:
            raise ProjectError(str(e)) from None
        if p.model_qube is not None:
            raise ProjectError(f"the model of {p.label} is the qube {p.model_qube}, and its lead "
                               f"has no network: a remote model takes a new lead on a network "
                               f"(qmcp project lead {p.label} ... --lead-netvm NET --model HOST:PORT)")
        try:
            if _netvm(vm) is None:
                raise ProjectError(f"{p.lead} has no network, so it reaches no model endpoint; "
                                   f"set its rules, or give the project a new lead on a network")
        except NetvmUnreadable:
            raise ProjectError(f"the network of {p.lead} cannot be read") from None
        rules = firewall.endpoint_rules(model)
    err = firewall.rules_refusal(list(rules))
    if err:
        raise ProjectError(err)
    before = firewall.read_rules(app, p.lead)
    try:
        stored = firewall.write_rules(app, p.lead, list(rules))
    except Exception as e:
        # Never leave rules live that the record does not hold: put back what was.
        try:
            firewall.restore_rules(app, p.lead, before)
            undone = "its rules were put back as they were"
        except Exception as e2:
            undone = f"its old rules could NOT be put back ({type(e2).__name__})"
        raise ProjectError(f"{p.lead}'s firewall was not set ({type(e).__name__}): {undone}") from e
    if model is not None:
        p.model = model
    p.lead_firewall = tuple(stored)
    projects.save(records)
    report.append(f"{p.slot}: {p.lead}'s firewall set ({len(stored)} rules)"
                  + (f", model {model}" if model else ""))


def _model_badge_holders(app, slot: str) -> list:
    """Every qube wearing `slot`'s model badge. A qube whose tags cannot be
    read stops the command: it may wear the badge."""
    badge = projects.model_badge(slot)
    out, unread = [], []
    for vm in app.domains:
        try:
            if badge in _tags(vm):
                out.append(vm.name)
        except core.Gone:
            continue
        except core.Unreadable:
            unread.append(vm.name)
    if unread:
        raise ProjectError(f"cannot read the tags of {', '.join(sorted(unread))}, so whether they "
                           f"wear {badge} is not known; try again")
    return sorted(out)


def _plan_model_qube(app, slot: str, name) -> None:
    """Check `name` (or None: no model qube) as `slot`'s model qube, changing
    nothing."""
    if name is not None:
        why = model_qube_refusal({vm.name: vm for vm in app.domains}, name)
        if why:
            raise ProjectError(f"'{name}' cannot be a model qube: {why}")
    _model_badge_holders(app, slot)


def _set_model_qube(report, app, records, p, name) -> None:
    """Make `name` the model qube of `p`'s slot, or with None give the slot
    none. In authority order: the slot's model badge comes off every other
    qube; the lead loses its network (a lead whose model is a qube has none);
    the model qube leaves p00, loses its network, is guarded and is killed if
    it runs (unless it is already a guarded model qube); the record names it;
    and only then does it wear the slot's model badge, which is what
    lets the lead reach it. Checked again here, against the fleet as it is
    now. A failure part-way leaves less authority than the command meant,
    never more, and the report says how far it got."""
    if name is None:
        return _set_model_qube_held(report, app, records, p, name)
    _project_qube_lock(name, True,
                       lambda held: _set_model_qube_held(report, app, records, p, name))


def _set_model_qube_held(report, app, records, p, name) -> None:
    """`_set_model_qube` with the model qube's lock held (none for None)."""
    _plan_model_qube(app, p.slot, name)
    badge = projects.model_badge(p.slot)
    for holder in _model_badge_holders(app, p.slot):
        if holder != name and (vm := _vm(app, holder)) is not None:
            _set_tags(vm, remove={badge})
            report.append(f"{p.slot}: {holder} is no longer its model qube")
    if name is None:
        p.model_qube = None
        projects.save(records)
        report.append(f"{p.slot}: the record names no model qube")
        return
    lead = _recorded_lead(app, p)
    if lead is not None:
        try:
            had = _netvm(lead)
        except NetvmUnreadable:
            raise ProjectError(f"the network of {p.lead} cannot be read") from None
        if had is not None:
            lead.netvm = None
            if _netvm(lead) is not None:
                raise ProjectError(f"{p.lead}'s network did not read back as none")
            report.append(f"{p.slot}: {p.lead} lost its network ({had}): a lead whose model "
                          f"is a qube has none")
    vm = _vm(app, name)
    tags = _tags(vm)
    if projects.member_badge(projects.HUB_SLOT) in tags:
        _set_tags(vm, remove={projects.member_badge(projects.HUB_SLOT)})
        report.append(f"{p.slot}: {name} is out of p00")
    try:
        had = _netvm(vm)
    except NetvmUnreadable:
        raise ProjectError(f"the network of {name} cannot be read") from None
    if had is not None:
        vm.netvm = None
        if _netvm(vm) is not None:
            raise ProjectError(f"{name}'s network did not read back as none")
        report.append(f"{p.slot}: {name} lost its network ({had})")
    managed = core.GUARDED not in tags
    # Guarding stops new calls from the hub, not the ones it started while the
    # qube was managed: those end with the qube, and so does anything started
    # in one the operator guarded before it became a model qube. One already a
    # guarded model qube is left alone: the hub could not reach it, and its
    # leads may be using it. A lead starts it again by connecting.
    kill = managed or not projects.model_slots(tags)
    if managed or tags & birth.LEGACY_TIER_TAGS:
        try:
            _set_tags(vm, add={core.GUARDED}, remove=tags & birth.LEGACY_TIER_TAGS)
        except Exception as e:
            # The guard may have landed before its read-back failed: a second
            # run would find it guarded, and spare it if it already serves
            # another project. So the kill comes first.
            if kill:
                _kill_model_qube(report, p.slot, vm, name, managed, type(e).__name__)
            raise
        report.append(f"{p.slot}: {name} is guarded")
    if kill:
        _kill_model_qube(report, p.slot, vm, name, managed)
    p.model, p.model_qube, p.lead_firewall = None, name, None
    projects.save(records)
    _set_tags(vm, add={badge})
    report.append(f"{p.slot}: model qube {name}; the lead reaches it on port {MODEL_PORT}")
    shared = sorted(projects.model_slots(_tags(vm)) - {p.slot})
    if shared:
        report.append(f"{p.slot}: WARNING: {name} also serves {', '.join(shared)}: "
                      f"{SHARED_MODEL_WARNING}")


def add_dump(app, key: str, name: str | None = None) -> list:
    """Give a project, or p00, its dump sink: a fresh offline drop box."""
    return _run(_add_dump, app, key, name)


def _add_dump(report, app, key, name):
    records = _load_records()
    p = records[projects.HUB_SLOT] if key == projects.HUB_SLOT else _project(records, key)
    if p.dump is not None:
        raise ProjectError(f"{p.slot} already has a dump sink, {p.dump}")
    prefix = birth.read_name_prefix()
    name = name or _sink_default_name(p)
    if name.startswith(prefix) or not core.valid_qube_name(name):
        raise ProjectError(f"a dump sink's name must be a qube name outside '{prefix}'")
    _make_sink(app, p.slot, name)
    p.dump = name
    try:
        projects.save(records)
    except Exception:
        left = _undo_sink(app, p.slot, name)
        if left:
            report.fail(f"{p.slot}: NOT undone: {left}")
        raise
    report.append(f"{p.slot}: dump sink {name} created (no network)")


def _halted_refusal(vm, name: str, where: str) -> str | None:
    """Why `name` may not go `where` while it runs, or None when it reads
    Halted. Whatever runs in it would go on there, with that place's reach. It
    is never killed for this, since a kill loses what is being written: the
    operator shuts it down. A power state that does not read refuses too."""
    state = _safe(vm.get_power_state, "unknown")
    if state == "Halted":
        return None
    now = ("its power state cannot be read" if state in ("NA", "unknown", None)
           else f"it is {state}")
    how = (f"qvm-unpause {name}, then qvm-shutdown {name}" if state == "Paused"
           else f"qvm-shutdown {name}")
    return (f"'{name}' goes {where} only when shut down, and {now}: what runs in it would go "
            f"on there; shut it down first ({how}), then run this again")


#: How long a qube moving between slots must read Halted, under
#: `qmcp-blocked`, before its badges change: Qubes' pre-start reads Halted,
#: and a start admitted before the badge, which the rulebook then refuses
#: anew, shows by then.
MOVE_SETTLE_S = 10.0


def _settled_halted(vm, seconds: float) -> str | None:
    """None when the qube reads Halted throughout `seconds`, else what it read."""
    deadline = time.monotonic() + seconds
    while True:
        state = _safe(vm.get_power_state, "unknown")
        if state != "Halted":
            return state
        if time.monotonic() >= deadline:
            return None
        time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))


def _hub_only(slots) -> bool:
    """True when every slot in `slots` is the hub's own: p00 or no slot."""
    return all(s in (None, projects.HUB_SLOT) for s in slots)


def move(app, name: str, target: str, confirm: bool = False, proxy: bool = False) -> list:
    """Move one of AI space's AppVMs or StandaloneVMs into p00, a project, or no
    slot. Moving a standalone the operator built into a project is the
    operator's approval of its OS, as approving a template is. Its network
    is not changed, so a project takes it only on one of its worker networks.
    Taking a qube out of one slot into another carries that slot's content
    across a trust boundary, and needs `confirm`.

    `proxy` makes the qube its slot's project proxy as well (the operator's
    way to make an existing qube one): `qmcp-proxy` goes on with the slot's badges, and
    `provides_network` is set last. A proxy stays one: it moves only while
    nothing sits on it, and never to no slot. A qube on a proxy moves only
    within that proxy's slot."""
    return _run(_move_locked, app, name, target, confirm, proxy)


def _move_locked(report, app, name, target, confirm, proxy=False):
    """`_move` under the qube's lock, taken inside the project locks (the
    create lock first, then a qube's, as a clone takes them)."""
    _project_qube_lock(name, True,
                       lambda held: _move(report, app, name, target, confirm, proxy))


def _project_qube_lock(name, must: bool, fn):
    """`_with_qube_lock` for a project command, whose refusals are
    ProjectErrors."""
    return _with_qube_lock(name, must, fn, error=ProjectError)


def _move(report, app, name, target, confirm, proxy=False):
    records = _load_records()
    vm = _vm(app, name)
    tags = set() if vm is None else _tags(vm)
    if core.UMBRELLA not in tags:
        raise ProjectError(f"no qube '{name}' in AI space")
    if not _workload(vm, proxy_ok=True) or core.GUARDED in tags:
        raise ProjectError(f"'{name}' is not a managed AppVM or StandaloneVM; templates and "
                           f"gateways join no slot (to make a proxy, leave provides_network "
                           f"off: --proxy sets it)")
    was_proxy = core.PROXY in tags
    if (proxy or was_proxy) and core.USE_TAG in tags:
        # The operator's mark of a router of his own (an enrolled gateway
        # once it provides network): a proxy wearing it is one AI has root
        # in, which `qmcp check` fails.
        raise ProjectError(f"'{name}' wears {core.USE_TAG}, the mark of an enrolled gateway, "
                           f"which is never a project proxy (qvm-tags {name} del "
                           f"{core.USE_TAG}, in dom0, if it is no router of yours)")
    if (proxy or was_proxy) and target == "none":
        raise ProjectError(f"'{name}' {'is' if was_proxy else 'would be'} a project proxy, "
                           f"which is a member of one slot; it never goes to no slot")
    if projects.LEAD in tags or projects.lead_slots(tags):
        raise ProjectError(f"'{name}' is a lead; use qmcp project lead")
    if projects.model_slots(tags) and target != "none":
        raise ProjectError(f"'{name}' is a model qube; a model qube joins no slot")
    if projects.BLOCKED in tags:
        raise ProjectError(f"'{name}' wears {projects.BLOCKED}: a create, a revoke or a move of "
                           f"it has not finished (qmcp check names it)")
    if _held(tags):
        raise ProjectError(f"'{name}' {HELD_WHY}")
    if proxy and (projects.LEAD in tags or projects.model_slots(tags)):
        raise ProjectError(f"'{name}' is a lead or a model qube, which is never a proxy")
    if target == "none":
        slot, p = None, None
    elif target == projects.HUB_SLOT:
        slot, p = projects.HUB_SLOT, None
    else:
        p = _project(records, target)
        slot = p.slot
    try:
        net = _netvm(vm)
    except NetvmUnreadable:
        raise ProjectError(f"the network of '{name}' cannot be read") from None
    up_tags = set()
    if net is not None:
        up = _vm(app, net)
        up_tags = set() if up is None else _tags(up)
    if core.PROXY in up_tags:
        # A proxy serves its own slot's members alone.
        if projects.member_slots(up_tags) != ({slot} if slot is not None else set()):
            raise ProjectError(f"'{name}' is on {net}, a proxy of another slot; clear its "
                               f"network first (qvm-prefs {name} netvm '')")
    elif p is not None and net is not None and net not in p.named_networks():
        raise ProjectError(f"'{name}' is on {net}, which is not one of {p.label}'s worker networks")
    current = projects.member_slots(tags)
    moving = current != ({slot} if slot is not None else set())
    if was_proxy and moving:
        served = _proxy_clients(app, name)
        if served:
            raise ProjectError(f"'{name}' is a proxy that serves {', '.join(sorted(served))}; "
                               f"move or clear those first")
    # p00 and no slot are both the hub's, so a move between them carries
    # nothing across; any other slot change does.
    crossing = moving and not _hub_only(current | {slot})
    # The move's own marker, taken off with its block; one already on stays.
    marker = core.HELD_MARKER not in tags
    where = "no slot" if slot is None else f"{p.label} ({slot})" if p is not None and p.label \
        else slot
    if crossing and (why := _halted_refusal(vm, name, f"into {where}")):
        raise ProjectError(why)
    if moving and not confirm:
        if slot is not None and current:
            raise ProjectError(f"'{name}' is in {', '.join(sorted(current))}: moving it carries "
                               f"that slot's content into {slot}; re-run with --yes")
    # The badges it wears after: its new slot's, and a proxy's.
    after = (tags - {projects.member_badge(s) for s in current}) \
        | ({projects.member_badge(slot)} if slot is not None else set()) \
        | ({core.PROXY} if proxy else set())
    # Authority comes off and goes on in the order that is never more than
    # either end: the old slot's badge comes off before the new one goes on.
    add_first = ({core.PROXY} if proxy else set()) - tags
    leaving = current - ({slot} if slot is not None else set())
    if crossing:
        # The rulebook refuses every call into a qube wearing `qmcp-blocked`,
        # so no start is admitted from here on; one admitted before it shows
        # while the qube must stay Halted. Only then do its slot badges change.
        # The shared marker goes on before the block and off after it, so
        # every instance's AI space and hub are kept out meanwhile too.
        try:
            if marker:
                _set_tags(vm, add={core.HELD_MARKER})
            _set_tags(vm, add={projects.BLOCKED})
        except core.Unreadable as e:
            raise ProjectError(f"'{name}' was given {projects.BLOCKED} for the move, but {e}, so "
                               f"it was moved nowhere; it may wear {projects.BLOCKED} now, which "
                               f"refuses every call into it: qvm-tags {name} del "
                               f"{projects.BLOCKED} once qmcp check is clean") from None
        state = _settled_halted(vm, MOVE_SETTLE_S)
        if state is not None:
            unblocked = _unblock_after_move(vm, name, marker)
            raise ProjectError(_halted_refusal(vm, name, f"into {where}")
                               or f"'{name}' read {state} while it was to stay shut down; "
                                  f"nothing was moved" + unblocked)
        report.append(f"{name}: shut down throughout {MOVE_SETTLE_S:g} s, under "
                      f"{projects.BLOCKED}")
    # A step below that fails leaves the move's block on: nothing reaches a
    # qube in a half-done move until the operator has looked.
    held = (f"; it still wears {projects.BLOCKED}, so nothing reaches it until you take it off "
            f"(qvm-tags {name} del {projects.BLOCKED})") if crossing else ""
    if add_first:
        try:
            _set_tags(vm, add=add_first)
        except core.Unreadable as e:
            report.fail(f"{name}: given {', '.join(sorted(add_first))}, but {e}; it was moved "
                        f"nowhere (qmcp check shows what is left)" + held)
            return
    if leaving:
        try:
            _set_tags(vm, remove={projects.member_badge(s) for s in leaving})
        except core.Unreadable as e:
            report.fail(f"{name}: taken out of {', '.join(sorted(leaving))}, but {e}; it was "
                        f"moved into nothing (qmcp check shows what is left)" + held)
            return
        report.append(f"{name}: out of {', '.join(sorted(leaving))}")
    if slot is not None and slot not in current:
        try:
            _set_tags(vm, add={projects.member_badge(slot)})
        except core.Unreadable as e:
            report.fail(f"{name}: put in {slot}, but {e} (qmcp check shows what is left)" + held)
            return
    if crossing and (state := _safe(vm.get_power_state, "unknown")) != "Halted":
        # Started meanwhile, though no call could be admitted into it (dom0,
        # say): the move is undone, to the badges it had, and said.
        how = ("its power state cannot be read now" if state in ("NA", "unknown", None)
               else f"it reads {state} now")
        try:
            _set_tags(vm, remove=after - tags, add=(tags - after) - {projects.BLOCKED})
            undone = "the move was undone"
        except Exception as e:
            undone = f"the move could NOT be undone ({type(e).__name__}; qmcp check shows it)"
        report.fail(f"{name}: {how}, so it may have started while it was moved: {undone}; "
                    f"shut it down (qvm-shutdown {name}), then move it again"
                    + _unblock_after_move(vm, name, marker))
        return
    if proxy:
        # Last, once the badge and the slot's are on: a qube that provides
        # network without the badge is a gateway, which `qmcp check` fails.
        try:
            if not core.is_netvm(vm):
                vm.provides_network = True
                if not core.is_netvm(vm):
                    raise core.Unreadable("provides_network did not read back")
        except Exception as e:
            report.fail(f"{name}: put in {slot} with {core.PROXY}, but provides_network could "
                        f"not be set ({type(e).__name__}); set it yourself (qvm-prefs {name} "
                        f"provides_network True)" + held)
            return
        report.append(f"{name}: a proxy of {slot}, providing network to its members only")
    if crossing:
        unblocked = _unblock_after_move(vm, name, marker)
        if unblocked:
            report.fail(f"{name}: moved" + unblocked)
            return
    report.append(f"{name}: {'no slot' if slot is None else slot}")
    prefix = birth.read_name_prefix()
    for q in records.values():
        if q.label and q.slot != slot and name.startswith(q.space(prefix)):
            report.append(f"{name}: its name stays inside '{q.space(prefix)}', so {q.label}'s lead "
                          f"can still detect it by name")


def _unblock_after_move(vm, name, marker: bool = True) -> str:
    """Take the move's `qmcp-blocked` off, then (`marker`) the marker it put
    on before it, unless a hold went on meanwhile, which keeps its marker: ""
    when they came off, else words."""
    try:
        _set_tags(vm, remove={projects.BLOCKED})
    except Exception as e:
        return (f"; it may still wear {projects.BLOCKED} ({type(e).__name__}), which refuses "
                f"every call into it: qvm-tags {name} del {projects.BLOCKED}")
    if not marker:
        return ""
    try:
        now = _tags(vm)
        if not _held(now) and not names.foreign_hold(now):
            _set_tags(vm, remove={core.HELD_MARKER})
        return ""
    except Exception as e:
        return (f"; it may still wear {core.HELD_MARKER} ({type(e).__name__}), which keeps "
                f"AI space and the hub out of it: qvm-tags {name} del {core.HELD_MARKER}")


def _kept_with_slot(vm, tags, slot: str) -> str | None:
    """Why a qube wearing `slot`'s member badge is not removed with the slot,
    or None. One that is a member of another slot too belongs to that project
    as well; a template, a disposable template or a gateway is something other
    qubes are built on or reach the network through; a model qube, a guarded
    qube, a dump sink and the hub are never a project's members. Each loses
    only `slot`'s badges. Raises `Unreadable` when its class cannot be read: the delete then
    neither removes nor strips it, as for a qube whose tags do not read."""
    others = sorted(projects.member_slots(tags) - {slot})
    if others:
        return f"also a member of {', '.join(others)}"
    models = sorted(projects.model_slots(tags))
    if models:
        return f"the model qube of {', '.join(models)}"
    if core.GUARDED in tags:
        return "guarded"
    if projects.DROP_BOX in tags:
        return "a dump sink"
    if vm.name == core.read_hub():
        return "the hub"
    if core.is_gateway(vm):
        return "a gateway"
    if core.is_template(vm):
        return "a template" if core.klass_of(vm) == "TemplateVM" else "a disposable template"
    return None


def _slot_members(app, slot: str) -> tuple:
    """([removed], [(kept, why)], [unread]) for the qubes wearing `slot`'s
    member badge, as a delete of it would treat them; unread: tags or class
    that do not read, neither removed nor stripped."""
    members, kept, unread = [], [], []
    for vm in app.domains:
        try:
            if core.is_member(vm, slot):
                why = _kept_with_slot(vm, core.tags_of(vm), slot)
                if why:
                    kept.append((vm.name, why))
                else:
                    members.append(vm.name)
        except core.Gone:
            pass
        except core.Unreadable:
            unread.append(vm.name)
    return sorted(members), sorted(kept), sorted(unread)


def _clients_first(app, names) -> list:
    """`names` in an order qubesd can remove them in: a qube before the proxy it
    sits on, since qubesd refuses to remove a network still in use. A network
    that cannot be read keeps the qube where it stands; qubesd's own refusal,
    reported, is then the worst case."""
    left, out = list(names), []
    nets = {}
    for name in left:
        try:
            vm = _vm(app, name)
            nets[name] = None if vm is None else _netvm(vm)
        except (NetvmUnreadable, core.Unreadable):
            nets[name] = None
    while left:
        used = {nets[n] for n in left}
        ready = [n for n in left if n not in used] or left[:1]
        for n in ready:
            left.remove(n)
        out.extend(ready)
    return out


def _release_sink(report, app, p) -> None:
    """Last in a delete: the kept sink leaves qmcp-mgmt's sight (qmcp-birth
    off), the operator's qube from now on. Every path that stops short names
    the dom0 step, since no later run knows the sink: its record is gone."""
    name, birth = p.dump, core.BIRTH_TAG
    step = f"qvm-tags {name} del {birth} in dom0 takes it out of qmcp's sight"
    try:
        vm = _vm(app, name)
        if vm is None:
            return                      # out of sight already, or removed
        tags = _tags(vm)
    except core.Gone:
        return
    except Exception as e:
        report.fail(f"{p.slot}: the dump sink {name} could not be read ({type(e).__name__}): "
                    f"if it still wears {birth}, {step}")
        return
    if birth not in tags:
        return
    badges = sorted(t for t in tags if projects.slot_badge_parts(t))
    if badges:
        report.fail(f"{p.slot}: the dump sink {name} still wears {', '.join(badges)}, so it "
                    f"keeps {birth}: once those are off, {step}")
        return
    try:
        vm.tags.discard(birth)
        if birth in core.tags_of(vm):
            raise RuntimeError("it did not come off")
    except core.Gone:
        pass                            # out of sight now: what taking it off does
    except Exception as e:
        report.fail(f"{p.slot}: the dump sink {name} keeps {birth} ({type(e).__name__}): {step}")


def _sink_unseen(app, p) -> bool:
    """The record's dump sink is not in qmcp-mgmt's sight: removed by the
    operator, or one that lost `qmcp-birth` (a sink from before 2.0) and may
    still wear the slot's dump badge. qmcp-mgmt cannot tell the two apart."""
    if p is None or not p.dump:
        return False
    try:
        return _vm(app, p.dump) is None
    except core.Unreadable as e:
        raise ProjectError(f"the dump sink {p.dump} could not be looked up ({e}); try again; "
                           f"nothing was changed")


def _sink_unseen_refusal(p) -> str:
    return (f"the dump sink {p.dump} is out of qmcp's sight, so qmcp cannot take its "
            f"{projects.dump_badge(p.slot)} badge off, and a new project in {p.slot} would copy "
            f"into it without a dialog. In dom0: if it still exists, qvm-tags {p.dump} add "
            f"{core.BIRTH_TAG} (or qvm-tags {p.dump} del {projects.dump_badge(p.slot)}) and run "
            f"this again; if you removed it, qmcp project delete {p.label or p.slot} --sink-removed "
            f"shows the plan that forgets it; nothing was changed")


def delete_plan(app, records: dict, key: str, sink_removed: bool = False) -> tuple:
    """What `qmcp project delete KEY --yes` would do, changing nothing: (it can
    run, the plan in words). Reads the records, the qubes and the hub file only, so
    the window and a proposal show it before anyone asks.
    It names every qube the delete removes, record or not."""
    p = projects.find(records, key)
    if p is None and key in projects.PROJECT_SLOTS:
        slot = key
    elif p is None or p.slot == projects.HUB_SLOT:
        return False, f"no project '{key}'"
    else:
        slot = p.slot
    members, kept, unread = _slot_members(app, slot)
    names = ", ".join(members) if members else "none"
    keeps = "".join(f"; it keeps {n} ({why}), which loses only {slot}'s badges"
                    for n, why in kept)
    # Every other qube wearing a badge of the slot (a leftover lead, a sink, a
    # stray badge) loses it and stays; the record's own are named below.
    holders, _ = _badges_of_slot(app, slot)
    named = set(members) | {n for n, _ in kept} | set(unread) | (
        {p.lead, p.dump, p.model_qube} if p is not None else set())
    strays = sorted(set(holders) - named)
    if strays:
        keeps += f"; it strips {slot}'s badges from {', '.join(strays)}, which stay"
    note = (f"; {', '.join(unread)} cannot be read now: a delete leaves "
            f"{'it' if len(unread) == 1 else 'each'} as it is while it cannot be read, and "
            f"{slot} stays in use; once it reads, it is removed or stripped like the rest"
            if unread else "")
    try:
        unseen = _sink_unseen(app, p)
    except ProjectError as e:
        return False, str(e)
    if unseen and not sink_removed:
        return False, _sink_unseen_refusal(p)
    if p is None:
        lead = _unmigrated_lead(app, slot, holders)
        if lead is not None:
            # Said before anything else: following the plan removes a 1.x
            # project's members, which `--lead-existing` would have kept.
            keeps += (f". WARNING: {lead} wears {projects.LEAD} and {slot}'s lead badge, so this "
                      f"looks like a 1.x project not yet re-entered; to keep its members, "
                      f"re-enter it instead: qmcp project create LABEL --lead-existing {lead}")
        return True, (f"{key} has no record: this finishes a delete, removing the qubes still "
                      f"wearing its member badge ({names}) and stripping its badges "
                      f"everywhere{keeps}{note}")
    model = f"; its model qube {p.model_qube} is kept and loses {p.slot}'s badge" \
        if p.model_qube else ""
    sink = (f"forgets its dump sink {p.dump}, which you said you removed" if sink_removed
            and unseen else f"keeps its dump sink {p.dump or '(none)'}")
    return True, (f"this removes {p.slot} '{p.label}': its lead {p.lead or '(none)'} and every "
                  f"member qube ({names}), and {sink}{model}{keeps}{note}")


def delete_project(app, key: str, sink_removed: bool = False) -> list:
    """Remove the lead and every member, keep the dump sink (minus its slot
    badge), strip every badge of the slot, and free it. Authority goes first:
    the lead's badges, then the record, then the qubes. Given a slot with no
    record but leftover badges, it finishes a delete that stopped half-way."""
    return _run(_delete_project, app, key, sink_removed)


def _delete_project(report, app, key, sink_removed=False):
    records = _load_records()
    p = projects.find(records, key)
    if p is None and key in projects.PROJECT_SLOTS:
        p = projects.Project(key)
        report.append(f"{key}: no record; finishing a delete")
    elif p is None or p.slot == projects.HUB_SLOT:
        raise ProjectError(f"no project '{key}'")
    else:
        # Before anything changes: a recorded sink out of qmcp-mgmt's sight
        # (one that lost `qmcp-birth`, as a sink from before 2.0 has) may still
        # wear the slot's dump badge, which no list here shows, so a new
        # project in the slot would copy into it without a dialog. qmcp-mgmt
        # cannot tell it from a sink the operator removed: his word decides.
        if _sink_unseen(app, p):
            if not sink_removed:
                raise ProjectError(_sink_unseen_refusal(p))
            report.append(f"the dump sink {p.dump} was not in qmcp's sight: forgotten, as you "
                          f"said it was removed (if it still exists, qvm-tags {p.dump} del "
                          f"{projects.dump_badge(p.slot)} in dom0)")
        held = []
        try:
            ours = _demote_lead(app, p, report, removing=True, keep=held)
            del records[p.slot]
            projects.save(records)
            report.append(f"{p.slot}: record of '{p.label}' deleted")
            if ours:
                err = _remove_qube_locked(app, p.lead, held.pop() if held else None)
                report.append(f"{p.slot}: removed {p.lead}") if not err else \
                    _not_removed(report, p.slot, p.lead, err)
        finally:
            for lock in held:
                lock.__exit__(None, None, None)
    # Only qubes really in the project are removed. A stray badge on a qube
    # outside AI space is stripped below, never the qube. A qube whose tags
    # cannot be read is neither removed nor stripped: the delete reports it,
    # and the slot stays in use until a run reads it.
    # A member of another slot too, a template, a disposable template, a
    # gateway, a model qube, a guarded qube, a dump sink or the hub is kept and
    # only loses this slot's badges, below (`_kept_with_slot`).
    members, kept, _ = _slot_members(app, p.slot)
    kept = dict(kept)
    for name in _clients_first(app, members):
        err = _remove_qube_locked(app, name)
        report.append(f"{p.slot}: removed {name}") if not err else \
            _not_removed(report, p.slot, name, err)
    holders, _ = _badges_of_slot(app, p.slot)
    for name in holders:
        try:
            vm = _vm(app, name)
            tags = set() if vm is None else _tags(vm)
            try:
                why = kept.get(name) or (_kept_with_slot(vm, tags, p.slot) if vm is not None
                                         and _member(tags, p.slot) else None)
            except core.Unreadable as e:
                # Neither removed nor stripped: still wearing the badge, it
                # keeps the slot in use until a run reads it.
                report.append(f"{p.slot}: left {name} as it is: {e}")
                continue
            if _member(tags, p.slot) and not why:
                # A member the first pass could not read: removed like the rest.
                err = _remove_qube_locked(app, name)
                report.append(f"{p.slot}: removed {name}") if not err else \
                    _not_removed(report, p.slot, name, err)
                continue
            strip = {t for t in tags if (q := projects.slot_badge_parts(t)) and q[1] == p.slot}
            if projects.LEAD in tags and projects.lead_badge(p.slot) in strip:
                strip.add(projects.LEAD)
            theirs = []
            if vm is not None and projects.DROP_BOX in tags:
                # The policy lets qmcp-mgmt take only a slot's dump badge (and
                # qmcp-birth) off a drop box: any other badge is the operator's.
                theirs = sorted(strip - {projects.dump_badge(p.slot)})
                strip -= set(theirs)
                if theirs:
                    report.fail(f"{p.slot}: the drop box {name} also wears {', '.join(theirs)}, "
                                f"which only you can take off: in dom0, "
                                + "; ".join(f"qvm-tags {name} del {t}" for t in theirs)
                                + f"; until then {p.slot} stays in use")
            if vm is not None and strip:
                try:
                    _set_tags(vm, remove=strip)
                except core.Unreadable as e:
                    report.append(f"{p.slot}: stripped {', '.join(sorted(strip))} from {name}, "
                                  f"but {e}; read again below")
                    continue
            if not strip:
                continue
            report.append(f"{p.slot}: stripped {', '.join(sorted(strip))} from {name}"
                          + (" (the dump sink, kept)" if name == p.dump else
                             " (the model qube, kept)" if name == p.model_qube else
                             f" (kept: {why})" if why else ""))
        except Exception as e:
            report.fail(f"{p.slot}: could NOT strip badges from {name} ({type(e).__name__})")
    if p.dump:
        _release_sink(report, app, p)
    left, unread = _badges_of_slot(app, p.slot)
    if left or unread:
        report.fail(f"{p.slot}: NOT reusable until these lose its badges: "
                    f"{', '.join(left + [f'{n} (tags unreadable)' for n in unread])}")
    else:
        report.append(f"{p.slot}: free")


def project_rows(app, records: dict) -> list:
    rows = []
    for slot in projects.SLOTS:
        p = records.get(slot)
        if p is None:
            continue
        badge = projects.member_badge(slot)
        members, blocked = 0, False
        for vm in app.domains:
            try:
                tags = core.tags_of(vm)
            except core.Gone:
                continue
            except core.Unreadable:
                members = None      # not known, never a count that skipped a qube
                break
            member = _member(tags, slot)
            members += member
            if projects.BLOCKED in tags and (member or (vm.name == p.lead and
                                                        projects.lead_badge(slot) in tags)):
                blocked = True
        try:
            used = budget.persistent_sum(app, badge)
        except Exception:
            used = None
        rows.append({"slot": slot, "label": p.label, "lead": p.lead, "members": members,
                     "used": used, "quota": p.quota, "templates": list(p.templates),
                     "networks": list(p.networks), "dump": p.dump, "model": p.model,
                     "model_qube": p.model_qube,
                     "lead_firewall": None if p.lead_firewall is None else list(p.lead_firewall),
                     "blocked": None if members is None else blocked})
    return rows
