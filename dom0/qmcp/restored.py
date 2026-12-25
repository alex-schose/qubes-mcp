"""qmcp.restored — a qube that came back from a backup, or was copied by hand,
waits for the operator's review.

Measured on Qubes 4.3.1 (2026-10-10): `qvm-backup-restore` and `qvm-clone`
both give a qube a NEW UUID and keep its tags and its features: measured for
`qvm-clone`, a restore beside the original, and a restore with the original
gone. A qube that came back with no label is held all the same. So qmcp-mgmt labels
every qube it brings into AI space or badges with the feature `qmcp-id`, set to
that qube's own UUID. A qube whose label is missing, or names another UUID, did
not get its badges from this install's qmcp-mgmt: it was restored, copied by hand,
or badged outside qmcp. Without that, a worker restored after months would join
whatever project holds its slot now, since the rulebook routes on badges alone
and a project's record keeps no list of its members.

- `label(vm)` writes the label whatever is there. A create calls it on the qube
  it has just made, which may carry its source's label (a clone copies features).
- `require_label(vm)` (every badge
  `fleet._set_tags` adds) labels a qube with no label and no `ai-managed`,
  `ai-dump` or qmcp badge, and refuses a qube whose label is another's, and a
  badged one with none, held or not. It never writes over another UUID's
  label: that would release a restored qube without the operator. (`manage`
  and `guard` label a qube outside the check's scope afresh; the block and the
  hold are written without a label.)
- `hold(app)`, run by `qmcp gate` (its timer), puts `qmcp-quarantine` on every qube in
  scope whose label does not match. The rulebook's A0 refuses every call into
  it and out of it, and the services refuse to operate it or create from it. It
  keeps the badges it came back with, so the review can show them. The
  lifecycle service refuses to remove a qube waiting for review even before
  the pass holds it. The same pass then holds every qube in
  AI space whose network is a held qube (`_hold_clients`): qubesd starts a
  qube's network first, so a client's start would wake a held proxy. Before
  all of that it lets go of every disposable in sight only by a `qmcp-birth`
  its template passed on (`let_go_inherited_birth`).
- `review(app, records)` lists every such qube, with the role its badges name
  and whether that agrees with the records today.
- `accept(app, name)` labels the qube, and only then lifts the hold, so a failure
  leaves it held; then it lifts the hold of the clients held only for it
  (`_release_clients`). `reject(app, name)` takes every qmcp badge off, the
  routed ones first and the hold last.

A qube is in scope when it wears `ai-managed`, `ai-dump` or any `qmcp-` badge.
Neither the hub nor a lead can write a feature outside its allowlist
(`menu-items`, `default-menu-items`, `service.*`, `vm-config.*`), and no rule
gives the hub or AI space an `admin.vm.feature` method, so neither can forge a
label. A label or a UUID that
cannot be read is never "matches": the pass leaves that qube for its next run,
and `qmcp check` reports the read.
"""
from __future__ import annotations

import hashlib
import os
import time

from qmcp import audit, birth, budget, core, names, projects

ID = core.ID_FEATURE
HOLD = core.QUARANTINE


def _hold(vm) -> None:
    """The hold, with its shared marker first: `mcp-held` keeps every other
    instance's AI space and hub out of a held qube (policy N), which the
    instance's own `qmcp-quarantine` cannot."""
    vm.tags.add(core.HELD_MARKER)
    vm.tags.add(HOLD)


def _release(vm) -> None:
    """The hold off, then its marker, unless the block (which wears the same
    marker) is on too. The caller reads the hold back."""
    vm.tags.discard(HOLD)
    now = core.tags_of(vm)
    # Another instance's hold or block wears the same marker: it stays theirs.
    if projects.BLOCKED not in now and not names.foreign_hold(now):
        vm.tags.discard(core.HELD_MARKER)
SERVICE = "qmcp gate"
CALLER = "gate"
#: How long the pass waits for a create in flight, in the create lock's
#: turnstile: creates that arrive after it wait behind it, so only the ones
#: already past it (at most the callers' slots) go first. It is short because
#: the next run waits for this one to end. A pass that cannot have the lock
#: still holds every unknown qube in scope that wears a tag the rulebook
#: routes on (`routed`): a create in flight is what the lock keeps from being
#: judged, and such a qube wears only the creation tags until it is labelled.
#: Only the rest waits for a pass that has the lock (the inherited-birth
#: let-go, a qube wearing only creation tags);
#: `qmcp gate` then exits 3 and says so.
LOCK_WAIT_S = 10
#: How long the hold waits for one qube's lock before holding it without.
HOLD_LOCK_WAIT_S = 2.0
#: The most the pass spends waiting for qube locks, in all: past it, a qube is
#: held without waiting (a hold only takes authority away) and settled below.
HOLD_PASS_S = 10.0
#: How long the holds made without a lock then wait, together, for those locks
#: again, so the calls that held them have finished, and each hold is read back.
HOLD_SETTLE_WAIT_S = 5.0
NOTICE = ("qubes-mcp is holding {name} for your review: it came back from a backup, or was "
          "copied by hand. Open the qubes-mcp window.")


def in_scope(tags) -> bool:
    """A qube the restore check judges. `qmcp-guarded` alone does not count:
    outside AI space it is what a revoke or a reject leaves, and it only keeps
    AI space out, so a copy of such a qube carries nothing to review. Nor do
    1.x's suffixed badges (`birth.leftover`), which grant nothing. Nor does a
    dump sink (`ai-dump`, outside AI space): the operator's alone to copy,
    restore or remove, and qmcp-mgmt, which sees a project's sink by its
    `qmcp-birth` but never removes it, holds none (a hand copy of one is the
    operator's act, never AI's). Nor do `qmcp-use` and `qmcp-adopt`: the
    operator's own tags, put on in dom0 (qmcp-mgmt can write neither), on a
    qube of theirs that qmcp-mgmt may only read, or that `qmcp manage` or
    `guard` is to take into AI space, which labels it then."""
    if core.UMBRELLA in tags:
        return True
    if projects.DROP_BOX in tags:
        return False
    return any(names.in_namespace(t) and t not in (core.GUARDED, core.USE_TAG, core.ADOPT_TAG)
               and not birth.leftover(t) for t in tags)


def routed(tags) -> bool:
    """Whether a qube in scope wears a tag the rulebook routes on that the
    pass must not leave in place while a create holds its lock: a slot, lead
    or model badge (`projects.is_slot_tag`), or `ai-managed` on a qube that is
    not guarded (the hub's exec, copy-out and firewall lines). A guarded qube
    wearing no slot badge is reached by nothing in AI space (rulebook A7);
    that is also what a revoke or a reject leaves for the moment between its
    block coming off and its last scope tag, under the create lock, which the
    pass must never hold. The creation tags (`qmcp-birth`, the block, the
    hold) route nothing."""
    if core.UMBRELLA in tags and core.GUARDED not in tags:
        return True
    return any(projects.is_slot_tag(t) for t in tags)


def _uuid(vm) -> str:
    try:
        return str(vm.uuid).strip().lower()
    except Exception as e:
        raise core.Unreadable(f"cannot read the UUID of {core.name_of(vm)}") from e


def label_of(vm):
    """The `qmcp-id` label, or None when there is none. Raises core.Unreadable."""
    try:
        value = vm.features.get(ID, None)
    except Exception as e:
        raise core.Unreadable(f"cannot read the {ID} feature of {core.name_of(vm)}") from e
    return None if value is None else str(value).strip().lower()


def labelled(vm) -> bool:
    """True when the qube's label is its own UUID. Raises core.Unreadable."""
    label = label_of(vm)
    return label is not None and label == _uuid(vm)


def born_of_its_template(vm, label) -> bool:
    """A disposable Qubes made itself (a preloaded one, or one launched by
    hand) from a labelled disposable template: Qubes copies the template's
    features, so its label is its template's UUID. Only one that cleans itself
    up (`auto_cleanup`) counts: Qubes leaves those out of backups, while a
    kept disposable (auto_cleanup off) is backed up like any qube and must be held when it comes
    back. Raises core.Unreadable."""
    if label is None or core.klass_of(vm) != "DispVM":
        return False
    try:
        cleans_up = vm.auto_cleanup
    except Exception as e:
        raise core.Unreadable(f"cannot read auto_cleanup of {core.name_of(vm)}") from e
    if cleans_up is not True:
        return False
    tpl = core.template_of(vm)
    return tpl is not None and label == _uuid(tpl) and labelled(tpl)


def known(vm) -> bool:
    """Labelled with its own UUID, or a disposable born of a labelled
    disposable template. Raises core.Unreadable."""
    label = label_of(vm)
    if label is not None and label == _uuid(vm):
        return True
    return born_of_its_template(vm, label)


def label(vm) -> None:
    """Label a qube qmcp-mgmt has just made. Raises on any failure: a create that
    cannot label its qube is rolled back, as one that cannot stamp it is."""
    vm.features[ID] = _uuid(vm)
    if label_of(vm) != _uuid(vm):
        raise RuntimeError(f"the {ID} label did not read back")


def label_direct(app, name: str) -> None:
    """`label` for a disposable, through direct admin calls: qubesadmin's
    domain cache lags `admin.vm.CreateDisposable` by seconds."""
    text = app.qubesd_call(name, "admin.vm.property.Get", "uuid").decode(errors="replace")
    parts = text.split(" ", 2)
    uid = (parts[2] if len(parts) == 3 else "").strip().lower()
    if not uid:
        raise RuntimeError("the new qube's UUID did not read")
    app.qubesd_call(name, "admin.vm.feature.Set", ID, uid.encode())
    back = app.qubesd_call(name, "admin.vm.feature.Get", ID).decode(errors="replace")
    if back.strip().lower() != uid:
        raise RuntimeError(f"the {ID} label did not read back")


def _leaving_blocked(vm, tags) -> bool:
    """A qube a revoke or a reject is taking out of AI space, or left
    part-way: it wears the leaving feature and the block, so the rulebook's
    A0 refuses every call into it and out of it, and its own command takes
    its label off before `ai-managed`. Not held: the hold would outlive the
    command's last step, and `qmcp check` names one left part-way."""
    if projects.BLOCKED not in tags:
        return False
    try:
        return core.leaving(vm) is not None
    except core.Unreadable:
        return False                # held, then: the restrictive answer


class NotReviewed(RuntimeError):
    """A badge was about to go on a qube whose label names another qube's UUID, or on a
    badged one with no label."""


def require_label(vm) -> None:
    """Before qmcp-mgmt gives a qube a badge: label it if it has no label and no
    badge, and refuse it if its label names another UUID, or if it already
    wears a badge with no label: either came back from a backup or a copy and
    waits for the operator's review, held or not yet. Raises."""
    if label_of(vm) is None:
        if in_scope(core.tags_of(vm)):
            raise NotReviewed(f"{core.name_of(vm)} wears qmcp badges with no label and waits "
                              f"for review (qmcp restored)")
        label(vm)
    if not labelled(vm):
        raise NotReviewed(f"{core.name_of(vm)} waits for review (qmcp restored)")


class Held:
    """What one pass did: qubes newly held, holds that failed, reads it could
    not make; `gone`, qubes removed by a call that was already running when
    they were held; `unsettled`, qubes held while a call kept their lock past
    both waits; `clients`,
    (qube, network) for each qube in AI space held because its network is held
    (`_hold_clients`); `let_go`, disposables in sight only by an inherited
    `qmcp-birth` that the pass took it off (`let_go_inherited_birth`), and
    `let_go_failed`, (qube, error) where that failed. `judged` is False when
    the pass could not run at all."""

    __slots__ = ("held", "failed", "unread", "judged", "gone", "unsettled", "clients",
                 "let_go", "let_go_failed")

    def __init__(self):
        self.held, self.failed, self.unread, self.judged = [], [], [], True
        self.gone, self.unsettled = [], []
        self.clients = []
        self.let_go, self.let_go_failed = [], []


def hold(app, lock_wait: float | None = None) -> Held:
    """Put `qmcp-quarantine` on every qube in scope whose label does not match.
    Holds the create lock, so a qube being created is never seen between its
    create and its label. Best-effort per qube: a qube it cannot read or hold
    is reported and tried again next run."""
    out = Held()
    try:
        fd = budget.acquire_create_lock(timeout=LOCK_WAIT_S if lock_wait is None else lock_wait,
                                        queue=True)
    except Exception:
        # A create holds the lock past the wait. The hold only takes authority
        # away, so it goes on for every qube that routes (`routed`); what needs
        # the lock waits for a pass that has it, and the pass says so.
        out.judged = False
        fd = None
    if fd is not None:
        # First, under the create lock (so no create of qmcp-mgmt's is in
        # flight): a disposable in sight only by a `qmcp-birth` it inherited
        # leaves it, before it could be judged, or held, as a qube of AI space.
        let_go_inherited_birth(app, out)
    # Bounded in all, whatever AI space keeps in flight: the qube locks are
    # waited for until the pass's budget is spent, then not at all, and the
    # holds made without one settle together after the loop.
    deadline = time.monotonic() + HOLD_PASS_S
    unsettled = []
    try:
        for vm in list(app.domains):
            try:
                klass = core.klass_of(vm)
                if klass == "AdminVM":
                    continue
                tags = core.tags_of(vm)
            except core.Gone:
                continue
            except core.Unreadable as e:
                out.unread.append(str(e))
                continue
            # A disposable the let-go above could not let go is not held:
            # it is no qube of AI space, and the next pass tries again.
            if not in_scope(tags) or _leaving_blocked(vm, tags) or inherited_birth(klass, tags):
                continue
            if fd is None and (HOLD in tags or not routed(tags)):
                # Without the create lock: a qube that routes on nothing may
                # be one a create is making, and waits for a pass that has the
                # lock; a held one needs nothing.
                continue
            try:
                if known(vm):
                    continue
            except core.Unreadable as e:
                out.unread.append(str(e))
                continue
            name = core.name_of(vm)
            if HOLD in tags:
                # Already held (a copy of a held qube copies the hold).
                _failure_cleared("hold", vm, name)
                continue
            # The qube's own lock, briefly: a service already past its check
            # (a remove, a start) lands before the hold, and none after it. A
            # hold only takes authority away, so it goes on without the lock
            # when it cannot be had, and settles once the call has finished.
            try:
                qfd = core.acquire_qube_lock(
                    name, max(0.0, min(HOLD_LOCK_WAIT_S, deadline - time.monotonic())),
                    queue=True)
            except core.Refusal:
                qfd = None
            if qfd is not None:
                # Judged again under the lock: an accept that held it while
                # this pass waited has labelled the qube, and the operator was
                # told it was accepted.
                try:
                    # Still in scope, too: a reject or a revoke that finished
                    # while this pass waited took it out of AI space.
                    now = core.tags_of(vm)
                    again = HOLD in now or not in_scope(now) or known(vm) \
                        or _leaving_blocked(vm, now)
                except core.Gone:
                    again = True
                except core.Unreadable as e:
                    out.unread.append(str(e))
                    again = True
                if again:
                    os.close(qfd)
                    continue
            try:
                _hold(vm)
                if HOLD not in core.tags_of(vm):
                    raise RuntimeError("the hold did not read back")
            except Exception as e:
                if core.is_gone(app, name):
                    # A remove already running landed first: nothing is left to hold.
                    out.gone.append(name)
                    _audit(name, False, "removed by a call that was already running")
                else:
                    out.failed.append((name, type(e).__name__))
                    if _new_failure("hold", vm, name, type(e).__name__):
                        _audit(name, False, f"not held: {type(e).__name__}")
                continue
            finally:
                if qfd is not None:
                    os.close(qfd)
            if qfd is None:
                unsettled.append((vm, name))
                continue
            out.held.append(name)
            _failure_cleared("hold", vm, name)
            _audit(name, True)
        settle_by = time.monotonic() + HOLD_SETTLE_WAIT_S
        for vm, name in unsettled:
            if _settle(app, vm, name, out,
                       max(0.0, min(HOLD_SETTLE_WAIT_S, settle_by - time.monotonic()))):
                continue
            out.held.append(name)
            _failure_cleared("hold", vm, name)
            _audit(name, True)
        _hold_clients(app, out, deadline)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except Exception:
                pass
    return out


def inherited_birth(klass: str, tags) -> bool:
    """A disposable that wears `qmcp-birth` and no other tag that puts it in
    qmcp-mgmt's scope (`ai-managed`, the operator's `qmcp-adopt`) or sight (a
    sink's `ai-dump`), and no block. qubesd puts qmcp-mgmt's
    `tag-created-vm-with` tags on every disposable of a disposable template
    qmcp-mgmt made, whoever makes the disposable and whether or not that
    template is still in scope (its `created-by-` tag stays, and a disposable
    gets its template's tags), so the tag is no birth of qmcp-mgmt's: every
    disposable qmcp-mgmt makes comes from a template wearing `ai-managed`,
    which the disposable then wears too. Left on, it would keep an operator's
    disposable of a template that left AI space in qmcp-mgmt's write scope.
    Not one that wears a slot or lead badge, a proxy's or the hold: let go,
    it would leave sight still wearing a badge the rulebook routes on (or a
    hold nobody could lift), where `qmcp check` no longer sees it. It stays
    in sight, for the restore check and `qmcp check`, which name it."""
    tags = set(tags)
    return (klass == "DispVM" and core.BIRTH_TAG in tags
            and not tags & {core.UMBRELLA, core.ADOPT_TAG, projects.DROP_BOX, projects.BLOCKED,
                            core.PROXY, core.QUARANTINE}
            and not any(projects.is_slot_tag(t) for t in tags))


def let_go_inherited_birth(app, out: Held) -> None:
    """Take `qmcp-birth` off every disposable `inherited_birth` names, read
    back while it is still listed: it leaves qmcp-mgmt's sight, as a revoke
    lets go. One audit line each; a failure is reported and tried again next
    pass. Takes nothing else off: the template's other tags it inherited
    (`qmcp-guarded`, `mcp-ai`) only keep AI space out."""
    for vm in list(app.domains):
        try:
            klass = core.klass_of(vm)
            if klass != "DispVM":
                continue
            tags = core.tags_of(vm)
        except core.Gone:
            continue
        except core.Unreadable as e:
            if str(e) not in out.unread:
                out.unread.append(str(e))
            continue
        if not inherited_birth(klass, tags):
            continue
        name = core.name_of(vm)
        try:
            vm.tags.discard(core.BIRTH_TAG)
            try:
                if core.BIRTH_TAG in core.tags_of(vm):
                    raise RuntimeError(f"{core.BIRTH_TAG} did not come off")
            except core.Gone:
                pass                # out of sight now: what taking it off does
        except core.Gone:
            continue
        except Exception as e:
            out.let_go_failed.append((name, type(e).__name__))
            _audit_let_go(name, False, f"{type(e).__name__}")
            continue
        out.let_go.append(name)
        _audit_let_go(name, True)


def _audit_let_go(name: str, ok: bool, error: str | None = None) -> None:
    try:
        audit.audit(SERVICE, CALLER, {"qube": name[:128], "let go": f"inherited {core.BIRTH_TAG}"},
                    ok, error)
    except Exception:
        pass


def _hold_clients(app, out: Held, deadline: float) -> None:
    """Hold every qube in AI space whose network is a held qube, to any depth
    (a client that is itself a proxy holds its own clients). qubesd starts a
    qube's network before the qube, so a held proxy would still be woken by a
    start of one of its clients: by qrexec, which starts the target of a call,
    or by hand. The client's hold (A0) keeps qrexec from starting it, and the
    services refuse to start a qube behind a held one. The same hold as a
    restored qube's, marker first (`_hold`). A client whose network cannot be
    read while any qube is held is held too: a failed read is never "not on
    it". Accepting the held network lets go of the clients held only for it
    (`_release_clients`); one that waits for review itself stays held."""
    held, candidates = set(), []
    for vm in list(app.domains):
        try:
            if core.klass_of(vm) == "AdminVM":
                continue
            tags = core.tags_of(vm)
        except core.Gone:
            continue
        except core.Unreadable as e:
            if str(e) not in out.unread:
                out.unread.append(str(e))
            continue
        name = core.name_of(vm)
        if HOLD in tags:
            held.add(name)
        elif core.UMBRELLA in tags and not _leaving_blocked(vm, tags):
            candidates.append((vm, name))
    changed = True
    while held and changed:
        changed = False
        for vm, name in list(candidates):
            try:
                up = core.netvm_of(vm)
            except core.Gone:
                candidates.remove((vm, name))
                continue
            except core.Unreadable as e:
                if str(e) not in out.unread:
                    out.unread.append(str(e))
                up = None
                unread = True
            else:
                unread = False
            if not unread and up not in held:
                continue
            candidates.remove((vm, name))
            try:
                qfd = core.acquire_qube_lock(
                    name, max(0.0, min(HOLD_LOCK_WAIT_S, deadline - time.monotonic())),
                    queue=True)
            except core.Refusal:
                qfd = None
            try:
                _hold(vm)
                if HOLD not in core.tags_of(vm):
                    raise RuntimeError("the hold did not read back")
            except Exception as e:
                if core.is_gone(app, name):
                    out.gone.append(name)
                    _audit(name, False, "removed by a call that was already running")
                else:
                    out.failed.append((name, type(e).__name__))
                    if _new_failure("hold", vm, name, type(e).__name__):
                        _audit(name, False, f"not held: {type(e).__name__}",
                               why=CLIENT_WHY)
                continue
            finally:
                if qfd is not None:
                    os.close(qfd)
            held.add(name)
            changed = True
            out.clients.append((name, "<unreadable>" if unread else up))
            if qfd is None:
                out.unsettled.append(name)
            _failure_cleared("hold", vm, name)
            _audit(name, True, why=CLIENT_WHY)


#: The audit's reason for a client's hold.
CLIENT_WHY = "its network is held"


def _chain(app, vm) -> list:
    """The names above `vm`, its network first, to `core.PROXY_DEPTH`. Raises
    core.Unreadable on a read that fails, and on a chain that loops or runs
    deeper (qubesd refuses both, so neither is an answer)."""
    out, here = [], vm
    for _ in range(core.PROXY_DEPTH):
        up = core.netvm_of(here)
        if up is None:
            return out
        if up in out:
            raise core.Unreadable(f"the network chain above {core.name_of(vm)} loops at {up}")
        out.append(up)
        here = core.lookup(app, up)
        if here is None:
            # Out of qmcp-mgmt's sight: an enrolled gateway or the operator's
            # network, which the restore check never holds.
            return out
    raise core.Unreadable(f"the network chain above {core.name_of(vm)} is too deep")


def network_held(app, vm) -> str | None:
    """Why `vm`'s network keeps it held, or None: a held qube on its network
    chain (`_chain`), or a chain that does not read, which is never "not
    held". qubesd starts a qube's network first, so accepting such a client
    would let a start of it boot the held qube above it."""
    try:
        chain = _chain(app, vm)
        above = [n for n in chain if (up := core.lookup(app, n)) is not None
                 and HOLD in core.tags_of(up)]
    except core.Gone:
        return None
    except core.Unreadable as e:
        return f"{e}, so whether its network is held is not known"
    return f"its network {above[0]} is held" if above else None


def _release_clients(app, name: str) -> tuple:
    """After `name` is accepted: lift the hold of every held qube in AI space
    whose network chain runs through `name` and holds no other held qube, and
    that is known itself (its own label), so it was held only for its
    network. Upstream first, to a fixed point, so a client of a client goes
    too. Returns (released, kept): `kept` names each such client that stays
    held and why (it waits for review itself, another qube above it is held,
    or a read failed: never released on a read that failed)."""
    released, kept = [], {}
    changed = True
    while changed:
        changed = False
        for vm in list(app.domains):
            try:
                if core.klass_of(vm) == "AdminVM":
                    continue
                tags = core.tags_of(vm)
            except (core.Gone, core.Unreadable):
                continue
            other = core.name_of(vm)
            if other == name or HOLD not in tags or core.UMBRELLA not in tags:
                continue
            try:
                chain = _chain(app, vm)
            except core.Gone:
                continue
            except core.Unreadable as e:
                kept[other] = str(e)
                continue
            if name not in chain:
                continue
            try:
                above = [n for n in chain if (up := core.lookup(app, n)) is not None
                         and HOLD in core.tags_of(up)]
                if above:
                    kept[other] = f"{above[0]} above it is held"
                    continue
                if not known(vm):
                    kept[other] = "it waits for review itself"
                    continue
                _release(vm)
                if HOLD in core.tags_of(vm):
                    raise RuntimeError("the hold did not come off")
            except core.Gone:
                continue
            except Exception as e:
                kept[other] = f"{type(e).__name__}: {e}"
                continue
            kept.pop(other, None)
            released.append(other)
            changed = True
            _audit(other, True, why=f"released: {name} was accepted")
    return released, kept


#: The failure a pass last logged for one qube and one step (`hold`),
#: keyed to the qube's UUID (a later qube of the same name is another qube), under
#: `core.RUN_DIR`: a step that keeps failing the same way leaves one
#: audit line, not one every 15 s, since a pass records what it changed. Every
#: pass still reports the failure (standard error, exit 3); a success, or a
#: failure of another kind, logs again; a boot clears them.
FAILED_PREFIX = "gate-failed."


def _failure_path(step: str, name: str, uuid: str) -> str:
    key = hashlib.sha256(f"{step}\0{name}\0{uuid}".encode()).hexdigest()[:32]
    return os.path.join(core.state_dir(), FAILED_PREFIX + key)


def _failure_key(vm, name: str):
    try:
        return _uuid(vm)
    except core.Unreadable:
        return None


def _new_failure(step: str, vm, name: str, reason: str) -> bool:
    """True when `reason` is not the failure last logged for this qube and
    step, and records it. A UUID, or a record, that cannot be read or written
    counts as new: a line too many is the safe side, a line missing is not."""
    uuid = _failure_key(vm, name)
    if uuid is None:
        return True
    path = _failure_path(step, name, uuid)
    core.state_dir_ready()
    try:
        if core.read_run_file(path, 256) == reason:
            return False
    except (OSError, ValueError):
        pass
    try:
        core.write_run_file(path, reason)
    except OSError:
        pass
    return True


def _failure_cleared(step: str, vm, name: str) -> None:
    uuid = _failure_key(vm, name)
    if uuid is None:
        return
    try:
        os.unlink(_failure_path(step, name, uuid))
    except OSError:
        pass


def _settle(app, vm, name: str, out: Held, wait: float | None = None) -> bool:
    """After a hold made without the qube's lock: wait for the lock again, so
    the call that held it has finished, then read the hold back. True when the
    qube is gone (that call removed it), or its hold could not be read back or
    put back, which `out` records; False otherwise: held, or not settled
    because the lock was not had again (`out.unsettled`)."""
    try:
        late = core.acquire_qube_lock(name, HOLD_SETTLE_WAIT_S if wait is None else wait,
                                      queue=True)
    except core.Refusal:
        late = None
    try:
        if late is None:
            # Still judged, without the lock: a reject or a revoke that took
            # the qube out of AI space meanwhile must not leave it held.
            try:
                if not in_scope(core.tags_of(vm) - {HOLD}):
                    _release(vm)
                    _audit(name, False, "taken out of AI space by a call that was already "
                                        "running")
                    return True
            except Exception:
                pass
            out.unsettled.append(name)
            return False
        if core.is_gone(app, name):
            out.gone.append(name)
            _audit(name, False, "removed by a call that was already running")
            return True
        try:
            # An accept that was already running labelled the qube and told
            # the operator so, or a reject or a revoke took it out of AI
            # space: the hold this pass put on comes off again.
            if not in_scope(core.tags_of(vm) - {HOLD}):
                _release(vm)
                if HOLD in core.tags_of(vm):
                    raise RuntimeError("the hold did not come off")
                _audit(name, False, "taken out of AI space by a call that was already running")
                return True
            if known(vm):
                _release(vm)
                if HOLD in core.tags_of(vm):
                    raise RuntimeError("the hold did not come off")
                _audit(name, False, "accepted by a call that was already running")
                return True
            if HOLD not in core.tags_of(vm):
                _hold(vm)
                if HOLD not in core.tags_of(vm):
                    raise RuntimeError("the hold did not read back")
        except Exception as e:
            out.failed.append((name, type(e).__name__))
            if _new_failure("hold", vm, name, type(e).__name__):
                _audit(name, False, f"not held: {type(e).__name__}")
            return True
        return False
    finally:
        if late is not None:
            os.close(late)


def _audit(name: str, ok: bool, error: str | None = None,
           why: str = "label does not match") -> None:
    try:
        audit.audit(SERVICE, CALLER, {"qube": name[:128], "held": why},
                    ok, error)
    except Exception:
        pass


def notify(held: Held) -> None:
    """One desktop notice per qube newly held, with fixed text and the qube's
    name, which qubesd restricts to letters, digits and `_.-`."""
    from qmcp import proposals
    for name in held.held:
        try:
            proposals.notify_text(NOTICE.format(name=name))
        except Exception:
            pass


# ------------------------------------------------------------------ review

def _role(name: str, tags, records: dict) -> tuple:
    """(what its badges make it, [why that disagrees with the records]). An
    empty list means the badges agree with the records as they are now."""
    tags = set(tags)
    roles, why = [], []
    for slot in sorted(projects.lead_slots(tags)):
        roles.append(f"lead of {slot}")
        p = records.get(slot)
        if p is None or p.lead != name:
            why.append(f"{slot}'s record names "
                       f"{'no such project' if p is None else (p.lead or 'no lead')} as lead")
    for slot in sorted(projects.member_slots(tags)):
        roles.append(f"member of {slot}")
        if slot != projects.HUB_SLOT and slot not in records:
            why.append(f"no project holds {slot}")
    for tag in sorted(tags):
        parts = projects.slot_badge_parts(tag)
        if parts is None:
            continue
        kind, slot = parts
        p = records.get(slot)
        if kind == "dump":
            roles.append(f"dump sink of {slot}")
            if p is None or p.dump != name:
                why.append(f"{slot}'s record names {getattr(p, 'dump', None) or 'no sink'}")
        elif kind == "model":
            roles.append(f"model qube of {slot}")
            if p is None or p.model_qube != name:
                why.append(f"{slot}'s record names "
                           f"{getattr(p, 'model_qube', None) or 'no model qube'}")
    if not roles:
        roles.append("guarded" if core.GUARDED in tags else
                     "managed" if core.UMBRELLA in tags else
                     "drop box" if projects.DROP_BOX in tags else "badged")
    return ", ".join(roles), why


def review(app, records) -> list:
    """Every qube waiting for review, as rows: one in scope whose label does not
    match, held or not yet, and one held whatever its label says (an accept that
    labelled it and stopped before lifting the hold). Fields: name, held, label
    (`none`, `another qube's` or `its own`), badges, role, held_for (why its network keeps a held qube
    held, `network_held`, or None), agrees, why. With
    `records` None (they could not be read) `agrees` and `why` are None: not
    known, never "disagrees". A qube that cannot be read is a row with
    `unreadable` set."""
    rows = []
    for vm in list(app.domains):
        try:
            klass = core.klass_of(vm)
            if klass == "AdminVM":
                continue
            tags = core.tags_of(vm)
        except core.Gone:
            continue
        except core.Unreadable as e:
            rows.append({"name": getattr(vm, "name", "?"), "unreadable": str(e)})
            continue
        if inherited_birth(klass, tags):
            continue                # no qube of AI space: the pass lets it go
        if not in_scope(tags) or _leaving_blocked(vm, tags):
            # One a revoke or reject is taking out of AI space, or left
            # part-way: blocked, never held, and `qmcp check`'s "left part-way"
            # names the command that finishes it.
            continue
        name = core.name_of(vm)
        try:
            lab = label_of(vm)
            own = lab is not None and lab == _uuid(vm)
            if not own and HOLD not in tags and born_of_its_template(vm, lab):
                continue
        except core.Unreadable as e:
            rows.append({"name": name, "unreadable": str(e)})
            continue
        if own and HOLD not in tags:
            continue
        role, why = _role(name, tags, records or {})
        # A held qube whose network chain runs through a held qube: accept
        # refuses it until that one is accepted or rejected.
        held_for = network_held(app, vm) if HOLD in tags else None
        rows.append({"name": name, "held": HOLD in tags,
                     "label": "its own" if own else "none" if lab is None else "another qube's",
                     "badges": sorted(t for t in tags if t != HOLD and
                                      (t in (core.UMBRELLA, projects.DROP_BOX)
                                       or names.in_namespace(t))),
                     "role": role, "held_for": held_for,
                     "agrees": None if records is None else not why,
                     "why": None if records is None else why})
    return sorted(rows, key=lambda r: r["name"])


class ReviewError(Exception):
    pass


def _subject(app, name: str):
    vm = core.lookup(app, name)
    if vm is None or core.klass_of(vm) == "AdminVM":
        raise ReviewError(f"no qube '{name}'")
    tags = core.tags_of(vm)
    if not in_scope(tags):
        raise ReviewError(f"'{name}' carries no qmcp badge")
    if HOLD not in tags and (labelled(vm) or born_of_its_template(vm, label_of(vm))):
        raise ReviewError(f"'{name}' is not waiting for review")
    return vm, tags


def _locked(name: str, must: bool, fn):
    """`fn()` under the qube's lock (`core.qube_lock`): an accept, which
    gives authority back, refuses when it is held past the wait; a reject,
    which takes it away, goes on without it."""
    if not core.valid_qube_name(name):
        raise ReviewError(f"no qube '{name}'")
    from qmcp import fleet
    try:
        lock = core.qube_lock(name, must=must)
        held = lock.__enter__()
    except core.QubeBusy as e:
        raise ReviewError(str(e)) from None
    except core.Refusal as r:
        if must:
            raise ReviewError(f"'{name}''s lock cannot be taken ({r.payload.get('error')}), so "
                              f"nothing was changed") from None
        return fn() + fleet.UNLOCKED
    try:
        return fn() + ("" if held else fleet.UNLOCKED)
    finally:
        lock.__exit__(None, None, None)


def accept(app, name: str) -> str:
    """Label the qube, then lift its hold, under its lock, and then the holds of its clients
    held only for it (`_release_clients`). Its other badges stay as they came
    back: `qmcp check` judges them against the records from here on."""
    return _locked(name, True, lambda: _accept(app, name))


def _accept(app, name: str) -> str:
    vm, tags = _subject(app, name)
    # A reject that stopped part-way has begun taking it out of AI space:
    # only that reject finishes it, while the hold keeps it waiting for one.
    try:
        left_by = core.leaving(vm)
    except core.Unreadable as e:
        raise ReviewError(f"{e}, so '{name}' is not accepted; nothing was changed") from None
    if left_by:
        again = "revoke" if left_by == "revoke" else "restored reject"
        raise ReviewError(f"a {left_by} of '{name}' stopped part-way: finish it (qmcp {again} "
                          f"{name}); nothing was changed")
    # Held for its network: accepted while a qube above it is still held, a
    # start of it would boot that one first. The network is accepted or
    # rejected first; accepting it releases the clients held only for it.
    why = network_held(app, vm)
    if why:
        raise ReviewError(f"'{name}' is held for its network: {why}. Accept or reject that "
                          f"first (accepting it releases the clients held only for it); "
                          f"nothing was changed")
    label(vm)
    # Whether this read saw the hold or the gate's pass put it on meanwhile.
    if HOLD in tags or HOLD in core.tags_of(vm):
        _release(vm)
        if HOLD in core.tags_of(vm):
            raise RuntimeError("the hold did not come off")
    released, kept = _release_clients(app, name)
    tail = ""
    if released:
        tail += f"; released its clients held for it: {', '.join(sorted(released))}"
    if kept:
        tail += "; still held: " + "; ".join(f"{n} ({why})" for n, why in sorted(kept.items()))
    return f"{name}: accepted; its badges stay as they came back{tail}"


def reject(app, name: str) -> str:
    """Take it out of AI space: guarded first, then every qmcp badge but the
    hold and the umbrella (the routed ones first), its label, the hold, the
    block, the hold's marker, and `ai-managed` last, since qmcp-mgmt reaches a qube only
    while it wears a scope tag. No moment leaves it routed and unheld, and
    between the hold and the last step the guard keeps the hub and AI space
    out of it (A7). `qmcp-guarded` stays on, as `mcp-ai` does: it denies AI
    space and grants nothing. The qube and its data stay. Under the create
    lock, then its lock (never the reverse), as a revoke: no restore pass
    judges it again, and holds it, once its block is off (`fleet._let_go`).
    A create lock not had stops it before that last step."""
    from qmcp import fleet
    with fleet._CreateLock() as created:
        return _locked(name, False, lambda: _reject(app, name, created))


def _reject(app, name: str, create_locked: bool = True) -> str:
    from qmcp import fleet
    # The hub is the hub by its file, not by a badge: a reject would take the
    # hold off it and leave it a caller. Refused, as every role command
    # refuses it, and while the file does not read, since it may be the hub.
    hub = core.read_hub()
    if hub is None:
        raise ReviewError(f"{core.HUB_PATH} cannot be read, so '{name}' may be the hub, which a "
                          f"reject would free from the hold; nothing was changed")
    if name == hub:
        raise ReviewError(f"'{name}' is the hub, which is the hub by its file and not by a badge: "
                          f"a reject would take the hold off it and leave it a caller. "
                          f"Accept it (qmcp restored accept {name}: the hold lifts); the hub "
                          f"changes only through a fresh install")
    vm, tags = _subject(app, name)
    again = f"run qmcp restored reject {name} again"
    # Its marker, then blocked and guarded, before anything comes off: once
    # the hold is off, A0's block still keeps every call out and nothing is
    # built on it until the last steps, and A7's guard after them.
    try:
        vm.features[core.LEAVING_FEATURE] = "reject"
        for t in (core.HELD_MARKER, projects.BLOCKED, core.GUARDED):
            if t not in tags:
                vm.tags.add(t)
    except Exception as e:
        raise ReviewError(f"'{name}' could not be blocked and guarded first "
                          f"({type(e).__name__}): {again}") from None
    keep = (HOLD, core.UMBRELLA, core.GUARDED, projects.BLOCKED, core.BIRTH_TAG,
            core.ADOPT_TAG)
    # What qmcp-mgmt takes off, as a revoke does (`birth.removable`): never
    # the operator's `qmcp-use`, nor a 1.x leftover. `ai-dump` stays too:
    # qmcp-mgmt may never take it off (the policy has no line for it), so a
    # drop box is the operator's to undo in dom0. A removal that fails does
    # not stop the others; the read-back names what is left, and the reject
    # then stops before the hold comes off, still held, blocked and guarded.
    strip = {t for t in tags if birth.removable(t) and t not in keep}
    problems = []
    for t in sorted(strip, key=fleet._removal_order):
        try:
            vm.tags.discard(t)
        except Exception as e:
            problems.append(f"{t} did not come off ({type(e).__name__})")
    try:
        left = sorted(t for t in core.tags_of(vm) if t in strip)
    except core.Unreadable as e:
        left = None
        problems.append(f"its badges were taken off, but {e}")
    if left:
        problems.append(f"it still wears {', '.join(left)}")
    if problems:
        raise ReviewError(f"'{name}' is held, blocked and guarded, but {'; '.join(problems)}: "
                          f"{again}")
    # The label it came back with goes too, while it is still in scope: it is
    # an ordinary qube now, and the operator bringing it back into AI space
    # later labels it afresh.
    try:
        try:
            del vm.features[ID]
        except KeyError:
            pass
        # The hold after the badges, and whether this read saw it or the
        # gate's pass put it on while the strip ran: a qube out of AI space is
        # never left held. Its marker after it.
        now = core.tags_of(vm)
        if HOLD in tags or HOLD in now:
            fleet._set_tags(vm, remove={HOLD})
    except Exception as e:
        raise ReviewError(f"'{name}' is blocked and guarded with its badges off, but its label "
                          f"or its hold did not come off ({type(e).__name__}): {again}") from None
    try:
        fleet._let_go(app, vm, name, "reject", create_locked=create_locked)
    except fleet.RoleError as e:
        raise ReviewError(str(e)) from None
    return (f"{name}: taken out of AI space ({len(strip)} badge(s) off, its label removed; "
            f"{core.GUARDED} stays, so AI space cannot reach it); the qube and its data stay")


def findings(app, add, unread: list | None = None) -> None:
    """`qmcp check`'s items: amber for each qube waiting for review, red for
    one in scope whose label does not match and that the pass has not held."""
    rows = review(app, None)
    held = [r["name"] for r in rows if r.get("held")]
    loose = [r["name"] for r in rows if not r.get("held") and "unreadable" not in r]
    bad = [r["unreadable"] for r in rows if "unreadable" in r]
    if loose:
        add("fail", "restored qubes",
            f"badged qube(s) qmcp-mgmt did not label, not yet held: {', '.join(loose)} "
            f"(the gate's next run holds them; qmcp restored list)")
    if held:
        add("warn", "restored qubes",
            f"held for your review: {', '.join(held)} (qmcp restored list, then accept or reject)")
    if not loose and not held and not bad:
        add("pass", "restored qubes", "none waiting for review")
    for msg in bad:
        add("error", "restored qubes", msg)
