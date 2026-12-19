"""qmcp.budget — the disk budget AI space lives inside.

The budget is the PERSISTENT footprint of every qube in AI space: each
qube's `private` volume, plus `root` for the classes whose root persists
(TemplateVM, StandaloneVM). A template-based root is copy-on-write and
`volatile` is reclaimed at shutdown, so neither is counted; counting them
over-stated real use about eightfold (measured 2026-06-12).

Two operator files, re-read on every call:
  /etc/qmcp/pool-cap     ceiling on the sum
  /etc/qmcp/private-cap  ceiling on any one qube's requested `private`

A project's lead creates inside a second limit, the project's disk quota from
its record: the same sum over the project's members only. A lead's create must
fit both. The lead itself is not a member, so only the fleet cap counts it.

`qmcp.GetPoolStats` and every create gate share `persistent_sum`, so the
`(used, cap, headroom)` the hub reads predicts its gate exactly, and a lead's
predicts its quota; the fleet cap applies to a lead's create on top. Refusals
never echo numbers.

The hub's figure counts a hidden project's members at the project's quota,
whatever they hold (`hub_sum`), and the hub's creates are judged on that figure
too: otherwise the hub, subtracting the projects it sees, would read a hidden
project's size, and a hidden lead could signal to it by creating. The real sum
still gates every create, the hub's included.

Creates are serialised by an exclusive lock held from the cap check through
the create, so two concurrent creates cannot both pass the same `used`.
The wait is bounded; a create that cannot get the lock in time is
refused, and a lock that cannot be opened at all refuses too.
"""
from __future__ import annotations

import os

from qmcp.core import UMBRELLA, Gone, Refusal, refuse, tags_of, take_queued_lock

CAP_PATH = "/etc/qmcp/pool-cap"
PRIVATE_CAP_PATH = "/etc/qmcp/private-cap"
LOCK_PATH = "/run/qmcp/state/create.lock"
LOCK_TIMEOUT_S = 120.0

DEFAULT_PRIVATE_BYTES = 2 * 1024 ** 3
PERSISTENT_ROOT_KLASSES = frozenset({"TemplateVM", "StandaloneVM"})

ERR_CAP_MISSING = "pool cap not configured"
ERR_CAP_EXCEEDED = "pool cap exceeded"
ERR_STATS_UNAVAILABLE = "pool stats unavailable"
ERR_PRIVATE_CAP_MISSING = "private cap not configured"
ERR_PRIVATE_TOO_LARGE = "private size exceeds per-qube limit"
ERR_QUOTA_EXCEEDED = "project quota exceeded"


def _read_int_file(path: str) -> int | None:
    """A non-negative integer on the first line, `# comment` allowed."""
    try:
        with open(path, encoding="utf-8") as f:
            head = f.read(256).split("#", 1)[0].strip()
        n = int(head)
    except (OSError, ValueError):
        return None
    return n if n >= 0 else None


def read_cap(path: str | None = None) -> int | None:
    return _read_int_file(CAP_PATH if path is None else path)


def read_private_cap(path: str | None = None) -> int | None:
    return _read_int_file(PRIVATE_CAP_PATH if path is None else path)


def _vol_size(vm, name: str) -> int:
    """A volume's provisioned size. A qube without that volume has 0; a volume
    that cannot be read raises, so a budget is never computed from a guess."""
    try:
        volume = vm.volumes[name]
    except KeyError:
        return 0
    return int(volume.size or 0)


def persistent_bytes(vm) -> int:
    total = _vol_size(vm, "private")
    if vm.klass in PERSISTENT_ROOT_KLASSES:
        total += _vol_size(vm, "root")
    return total


def persistent_sum(app, badge: str | None = None, skip: frozenset = frozenset()) -> int:
    """Σ persistent_bytes over AI space, or over the qubes in AI space that
    wear `badge` (a project's member badge), leaving out any qube that wears a
    badge in `skip`. Raises if anything it must count,
    or any qube's tags, cannot be read: an under-count would let a create
    through the cap, and a qube whose tags cannot be read may be in AI space.
    A qube qubesd says is gone (removed since the list was read) is skipped:
    it holds no disk.

    The list is read afresh: qubesadmin reads it once per process and keeps
    it, and a create's budget is judged under the create lock, after a wait
    in which the creates ahead of it landed. A list from before the wait
    would leave them out, and every one of several parallel creates would
    find the same room."""
    clear = getattr(app.domains, "clear_cache", None)
    if clear is not None:
        clear()
    total = 0
    for vm in app.domains:
        try:
            tags = tags_of(vm)
        except Gone:
            continue
        if UMBRELLA in tags and (badge is None or badge in tags) and not skip & tags:
            total += persistent_bytes(vm)
    return total


def hub_sum(app, hidden: dict) -> int:
    """What the hub is told AI space holds: the real sum without the members of
    the hidden projects, plus each hidden project's quota. `hidden` maps a
    hidden project's member badge to its quota. A member is told by its slot's
    member badge, not by `qmcp-hubblind`, which a qube can lose. A hidden
    project over its quota (only the operator can put it there) makes this an
    under-count; the real sum still gates the create."""
    return persistent_sum(app, skip=frozenset(hidden)) + sum(hidden.values())


def check_private_size(requested: int | None, path: str | None = None) -> None:
    if requested is None:
        return
    cap = read_private_cap(path)
    if cap is None:
        raise refuse(ERR_PRIVATE_CAP_MISSING)
    if requested > cap:
        raise refuse(ERR_PRIVATE_TOO_LARGE)


def estimate_new_private(requested: int | None) -> int:
    """A new qube's private is at least the Qubes default, which cannot shrink."""
    if requested is None:
        return DEFAULT_PRIVATE_BYTES
    return max(int(requested), DEFAULT_PRIVATE_BYTES)


def check_cap(app, estimate: int, path: str | None = None, hidden: dict | None = None) -> None:
    """The fleet cap. `hidden` (the hub's creates): judge the hub's figure
    (`hub_sum`) first, so a refusal tells the hub nothing its figure does not."""
    cap = read_cap(path)
    if cap is None:
        raise refuse(ERR_CAP_MISSING)
    if hidden is not None:
        try:
            seen = hub_sum(app, hidden)
        except Exception as e:
            raise Refusal({"ok": False, "error": ERR_STATS_UNAVAILABLE},
                          error_class=type(e).__name__) from None
        if seen + estimate > cap:
            raise refuse(ERR_CAP_EXCEEDED)
    try:
        used = persistent_sum(app)
    except Exception as e:
        raise Refusal({"ok": False, "error": ERR_STATS_UNAVAILABLE},
                      error_class=type(e).__name__) from None
    if used + estimate > cap:
        raise refuse(ERR_CAP_EXCEEDED)


def check_quota(app, badge: str, quota: int, estimate: int) -> None:
    """A lead's create must fit its project's quota (the members' sum)."""
    try:
        used = persistent_sum(app, badge)
    except Exception as e:
        raise Refusal({"ok": False, "error": ERR_STATS_UNAVAILABLE},
                      error_class=type(e).__name__) from None
    if used + estimate > quota:
        raise refuse(ERR_QUOTA_EXCEEDED)


def acquire_create_lock(path: str | None = None, timeout: float | None = None,
                        queue: bool = False) -> int:
    """The create lock, or a refusal. Released when the process exits.
    `queue`: an operator's command or the restore check, which waits in the
    lock's turnstile (`core.take_queued_lock`), so creates arriving after it
    wait behind it rather than taking the lock first each time it is freed.

    The services (a non-root dom0 user in `qubes`) and the operator's project
    commands (root) share this file, so whoever creates it must leave it
    group-writable: created by root under sudo it came out 0600 (measured on
    Qubes 4.3.1) and locked every service out of it. tmpfiles also declares
    it, and its turnstile, 0660."""
    try:
        fd = take_queued_lock(LOCK_PATH if path is None else path,
                              LOCK_TIMEOUT_S if timeout is None else timeout, 0.2, queue)
    except OSError:
        raise refuse("qmcp runtime directory unavailable") from None
    if fd is None:
        raise refuse("busy: another create is in progress")
    return fd
