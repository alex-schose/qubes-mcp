"""qmcp.core — the shared, fail-closed check every qmcp.* service runs.

Identity is qrexec's: the caller is `QREXEC_REMOTE_DOMAIN`, set by dom0's
qrexec daemon, and nothing sits between a principal and this code. Two kinds
of principal call the services:

- the HUB, named in `/etc/qmcp/hub`. It operates every managed qube.
- a LEAD, named in a project record (`qmcp.projects`) and wearing that slot's
  lead badges. Both must agree, or the caller is no principal. A lead
  operates its own project's members and references its approved templates.

A qube is in AI space when it carries the umbrella tag `ai-managed`. Inside AI
space it is MANAGED (operable by its principal, templates included for the
hub) or GUARDED (`qmcp-guarded`, or a gateway: listed, read and referenced,
never operated). A qube that provides network is a gateway unless it wears
`qmcp-proxy`: a project's own proxy, managed like any member (`PROXY`). Everything a principal may not see answers exactly like a
qube that does not exist, at the same cost.

Every check here fails closed. A read of a qube that fails is never an
answer: `tags_of`, `is_gateway` and the readers beside them raise
`Unreadable`, and each decision turns that into its restrictive answer
(refused, guarded, in use). `tags_of` raises `Gone`, a kind of `Unreadable`,
when qubesd says the qube no longer exists. A property read cannot tell that
apart from a failed read: qubesadmin turns the answer into its property-access
error. `lookup` and the by-name checks answer None or False instead, which
`_resolve` and `_resolve_member` refuse. qubesadmin's property errors are
AttributeErrors, so a property is never read with a default (`getattr(vm, "x",
default)` would return the default for a failed read);
`tests/test_strict_reads.py` refuses the pattern. A missing hub
file means no caller is the hub, an unreadable project record means no caller
is a lead, and a missing runtime directory refuses the call.
"""
from __future__ import annotations

import errno
import fcntl
import io
import json
import os
import re
import stat
import sys
import time

from qmcp import names, projects

UMBRELLA = names.UMBRELLA
GUARDED = names.badge("guarded")
#: 1.x's window badges. They grant nothing in 2.0, which has no windows, and
#: no policy line routes on either. Kept so qmcp can recognise a qube still wearing one after
#: a migration (`qmcp check` names it, and the role commands take it off). Outside
#: `scope.TAG_VOCABULARY`, as every badge a principal does not read.
OPEN = "qmcp-open"
OPEN_FW = "qmcp-open-fw"

#: A qube that came back from a backup or was copied by hand, held for the
#: operator's review (`qmcp.restored`). qmcp-mgmt labels every qube it brings
#: into AI space or badges with the feature `ID_FEATURE` set to the qube's own UUID; a
#: restore and a `qvm-clone` keep the feature and give the qube a new UUID, so
#: the label stops matching. The gate's pass then puts `QUARANTINE` on it, and
#: the rulebook's A0 refuses every call into it and out of it. Like 1.x's
#: window badges it is outside `scope.TAG_VOCABULARY`.
QUARANTINE = names.badge("quarantine")
#: The marker every instance shares for a held or blocked qube: on before
#: the hold or the block, off after it, so no other instance's hub or AI space
#: reaches a qube this one holds.
HELD_MARKER = "mcp-held"
#: On every AI qube, beside `ai-managed`, in every instance: qubesd puts it on
#: what qmcp-mgmt creates, qmcp-mgmt on a qube it adopts, before `ai-managed`;
#: it never comes off (the policy has no tag.Remove line for it).
AI_MARKER = "mcp-ai"
#: The tags that put a qube in qmcp-mgmt's scope besides `UMBRELLA`.
BIRTH_TAG, ADOPT_TAG = names.badge("birth"), names.badge("adopt")
#: The operator's tag that lets qmcp-mgmt read a qube outside its scope: on a
#: qube that provides network it enrolls it as a gateway; on a template, AI
#: may build on it. Read-only.
USE_TAG = names.badge("use")
#: The feature a revoke or a reject sets first and takes off in its last step
#: ("revoke" or "reject"): a qube that wears it was left part-way, blocked and
#: guarded, and only that command finishes it. A feature, which neither AI
#: space nor the hub can write, so the block it explains is told apart from a
#: create's or a move's.
LEAVING_FEATURE = names.badge("leaving")


def leaving(vm) -> str | None:
    """The command a qube was left part-way by ("revoke", "reject"), or None.
    Raises `Unreadable` (`Gone` for a qube removed meanwhile): each caller
    takes its own restrictive answer."""
    try:
        v = vm.features.get(LEAVING_FEATURE, None)
    except KeyError:
        raise Gone(f"{name_of(vm)} no longer exists") from None
    except Exception:
        raise _gone_or_unreadable(vm, "the leaving mark") from None
    return str(v) if v else None
ID_FEATURE = names.badge("id")

#: A project proxy: a member of one slot that provides network to
#: that slot's members only. qmcp-mgmt puts it on when the qube becomes one (a
#: principal's spawn with `provides_network`, or `qmcp project move --proxy`),
#: before `provides_network` is set; nothing in AI space can tag. A qube that
#: provides network without it is a gateway, guarded whatever it carries.
#: `qmcp check` proves the rest (`fleet` check 3): one slot, not a lead, its
#: clients all of that slot, its own network an enrolled gateway on the slot's
#: list, another proxy of the slot, or none.
PROXY = names.badge("proxy")
#: How far up a chain of proxies a check walks before it calls the chain broken.
#: qubesd refuses loops; this bounds a walk over a fleet read that changed under it.
PROXY_DEPTH = 16

#: A value that could not be read, where one is shown: never a qube name or a
#: state, so nothing that reads it can take it for none.
UNREADABLE = "<unreadable>"

def admin_app():
    """qubesd through the Admin API: from qmcp-mgmt, a qube, every call is a
    qrexec call the policy decides (qubesadmin picks the remote client there);
    elsewhere (the tests), the local socket. No cache: a read is always qubesd's answer now."""
    import qubesadmin
    return qubesadmin.Qubes()


HUB_PATH = "/etc/qmcp/hub"
RUN_DIR = "/run/qmcp"

#: Requests larger than this are refused before they are parsed.
MAX_REQUEST_BYTES = 64 * 1024
#: Concurrent qmcp.* calls the hub may hold open in qmcp-mgmt.
MAX_CONCURRENT_CALLS = 8
#: Concurrent calls one lead may hold, and all leads together. The leads' pool
#: is separate from the hub's slots, so no lead can lock the hub out. Each
#: call is a Python process in qmcp-mgmt (an AppVM, memory 400 / maxmem 4000 as
#: the README makes it). Measured on Qubes 4.3 (2026-12-23): with 8 hub calls
#: held and 16 lead calls, qmcp-mgmt used 457 of 1321 MiB,
#: a 9th hub call and a 5th from one lead were refused, and `qmcp gate` ran in
#: 0.53 s.
LEAD_CALLS = 4
LEADS_POOL = 16
LEADS_POOL_KEY = "@leads"

NOT_FOUND = {"ok": False, "error": "not found"}
GUARDED_REFUSAL = {"ok": False, "error": "guarded: reference only"}
BLOCKED_REFUSAL = {"ok": False, "error": "blocked: the qube is being created, moved, revoked or rejected"}
QUARANTINE_REFUSAL = {"ok": False, "error": "held for the operator's review"}
NOT_AUTHORIZED = {"ok": False, "error": "caller is not a qmcp principal"}
FOREIGN_REFUSAL = {"ok": False, "error": "another qmcp instance holds or reaches this qube"}


class Unreadable(Exception):
    """A read of a qube that failed. Never an answer: each caller turns it into
    its restrictive one."""


class Gone(Unreadable):
    """qubesd says the qube no longer exists (qubesadmin's
    QubesVMNotFoundError, a KeyError): one removed after the domain list was
    read, which disposables often are. A loop over the fleet may skip it: it
    holds no disk and wears no badge. A decision about that qube refuses."""


class Refusal(Exception):
    """A response to send instead of doing the operation."""

    def __init__(self, payload: dict, error_class: str | None = None) -> None:
        super().__init__(payload.get("error"))
        self.payload = payload
        self.error_class = error_class


def refuse(error: str) -> Refusal:
    return Refusal({"ok": False, "error": error})


#: A Qubes qube name. Used on everything that becomes a lookup, so a name that
#: could not exist is refused without asking qubesd about it.
valid_qube_name = projects.valid_qube_name


# --------------------------------------------------------------- the caller

def caller(environ=None) -> str:
    """The calling qube, as qrexec's daemon reports it."""
    env = os.environ if environ is None else environ
    name = env.get("QREXEC_REMOTE_DOMAIN", "")
    if not valid_qube_name(name):
        raise Refusal(NOT_AUTHORIZED)
    return name


def read_hub_word(path: str | None = None) -> str | None:
    """The qube name the hub file holds, whatever it is, or None: for the
    check's and setup's words only. Authority reads `read_hub`."""
    try:
        with open(HUB_PATH if path is None else path, encoding="utf-8") as fh:
            word = fh.read(256).split("#", 1)[0].strip()
    except (OSError, UnicodeDecodeError):
        return None
    return word if valid_qube_name(word) else None


def read_hub(path: str | None = None) -> str | None:
    """The hub's name from the operator file, or None.

    Written once by `qmcp setup`, naming this instance's hub (names.HUB), the
    one qube the policy file lets call as the hub. Absent, empty, malformed or
    naming any other qube means there is no hub, so the hub's calls are
    refused rather than another caller being trusted as the hub.
    """
    word = read_hub_word(path)
    return word if word == names.HUB else None


class Principal:
    """Who is calling: the hub, or a lead with its project record."""

    __slots__ = ("name", "kind", "project", "uuid")

    def __init__(self, name: str, kind: str, project=None, uuid=None) -> None:
        self.name, self.kind, self.project = name, kind, project
        #: A lead's own UUID, read with its badges: the qube that sent the
        #: call, which a later check must find again under the same name
        #: (`principal`'s `sender`). None for the hub.
        self.uuid = uuid

    @property
    def slot(self):
        return None if self.project is None else self.project.slot

    def is_hub(self) -> bool:
        return self.kind == "hub"

    def __repr__(self):
        return f"<Principal {self.kind} {self.name}>"


def lead_badges_agree(tags, slot: str) -> bool:
    """A lead wears the umbrella, `qmcp-lead` and exactly its own slot's lead
    badge, no member badge and no model badge, and is not guarded. A blocked
    lead (`qmcp-blocked`: being born, or being revoked) is no principal, and
    acts on nothing. Nor is one held for
    the operator's review (`qmcp-quarantine`): a lead restored from a backup is
    a lead again only once the operator accepts it."""
    tags = set(tags)
    return (UMBRELLA in tags and projects.LEAD in tags and GUARDED not in tags
            and projects.BLOCKED not in tags and QUARANTINE not in tags
            and projects.lead_slots(tags) == {slot} and not projects.member_slots(tags)
            and not projects.model_slots(tags))


#: `sender_uuid`'s answer when the sender's UUID could not be read.
SENDER_UNREAD = object()


def _uuid_by_name(app, name: str) -> str:
    """The UUID of the qube named `name` now, by one qubesd read. Raises
    Unreadable when the read fails or answers nothing."""
    try:
        text = app.qubesd_call(name, "admin.vm.property.Get", "uuid").decode(errors="replace")
    except Exception as e:
        raise Unreadable(f"uuid ({type(e).__name__})") from None
    parts = text.split(" ", 2)
    uid = (parts[2] if len(parts) == 3 else "").strip().lower()
    if not uid:
        raise Unreadable("uuid (empty)")
    return uid


def sender_uuid(app, caller_name: str, hub: str | None):
    """Which qube sent this call, read when the call starts and before its
    request is read: the UUID of the qube a project record names as a lead
    under the caller's name, or None for any other caller (the hub, and a
    caller that is no lead, whom `principal` refuses by name). SENDER_UNREAD
    when it could not be read: `principal` then refuses a lead as a read that
    failed. A lead replaced under the same name (`qmcp project lead`) while
    the request was still arriving is then another qube by the time it is
    checked, and refused."""
    if hub is not None and caller_name == hub:
        return None
    try:
        if projects.by_lead(projects.load(), caller_name) is None:
            return None
    except projects.ProjectsUnreadable:
        # No record read is no answer about who the caller is: a failed read,
        # never "nothing to bind".
        return SENDER_UNREAD
    try:
        return _uuid_by_name(app, caller_name)
    except Unreadable:
        return SENDER_UNREAD


def principal(app, caller_name: str, hub: str | None = None, sender=None) -> Principal:
    """The caller as a principal, or NOT_AUTHORIZED.

    The hub is recognised by its name alone, from its file, at no qubesd
    cost: it is no qube of `qmcp-mgmt`'s scope, so its tags are not read. A
    blocked or held hub is refused by the rulebook (A0 refuses every call from
    a qube wearing `qmcp-blocked` or `qmcp-quarantine`), before any service
    runs; nothing of qmcp's puts either on it. A lead must be
    named as the lead of a project in the record file AND wear that slot's
    lead badges, read with one qubesd call. A record without the badges, or
    badges without a record, is no principal: the record says what a slot
    may do, and the badges are what the rulebook routes on.

    A lead is also bound to its qube: its UUID is read after its badges, and
    when `sender` is given (the UUID read when the call started,
    `sender_uuid`, or a principal's own on a check made again under a lock)
    it must be the same qube, or the caller is no principal: a lead change
    reuses the old lead's name. A read of the lead's badges or UUID that
    fails raises Unreadable, which the funnel answers as a read that failed:
    a principal it could not read is no answer about who the caller is.
    """
    if hub is None:
        hub = read_hub()
    if hub is not None and caller_name == hub:
        return Principal(caller_name, "hub")
    try:
        records = projects.load()
    except projects.ProjectsUnreadable:
        # No lead is recognised, and the caller is told the read failed: a
        # record file that does not read is no verdict on who it is.
        print("principal: the project records did not read", file=sys.stderr)
        raise Unreadable("project records") from None
    project = projects.by_lead(records, caller_name)
    if project is None or project.slot == projects.HUB_SLOT:
        raise Refusal(NOT_AUTHORIZED)
    try:
        raw = app.qubesd_call(caller_name, "admin.vm.tag.List")
        tags = set(raw.decode(errors="replace").split())
    except Exception as e:
        print(f"principal: the caller's tags did not read ({type(e).__name__})",
              file=sys.stderr)
        raise Unreadable(f"tags ({type(e).__name__})") from None
    if not lead_badges_agree(tags, project.slot):
        raise Refusal(NOT_AUTHORIZED)
    if sender is SENDER_UNREAD:
        print("principal: the sender's uuid did not read when the call started",
              file=sys.stderr)
        raise Unreadable("sender uuid")
    try:
        uid = _uuid_by_name(app, caller_name)
    except Unreadable as e:
        print(f"principal: the caller's {e} did not read", file=sys.stderr)
        raise
    if sender is not None and uid != sender:
        raise Refusal(NOT_AUTHORIZED)
    return Principal(caller_name, "lead", project, uid)


# ------------------------------------------------------------------ the caps

#: How long a caller has to send its whole request. The request is read while
#: the caller holds its call slots: a stream left open would hold them for
#: ever (the hub's own transport closes it as soon as it has written).
REQUEST_TIMEOUT_S = 15.0


def _read_bounded(stream, n: int):
    """Up to `n` bytes, until end of stream, within `REQUEST_TIMEOUT_S` in all;
    refused past it. A stream with no descriptor (a test's) is read as it is."""
    import select
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError, io.UnsupportedOperation):
        return stream.read(n)
    deadline = time.monotonic() + REQUEST_TIMEOUT_S
    chunks, total = [], 0
    while total < n:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            raise refuse("request timed out")
        chunk = os.read(fd, min(65536, n - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def read_request(stream, limit: int | None = None) -> dict:
    """Read and parse one JSON request object, at most `limit` bytes.

    The cap is checked on the raw bytes before json.loads runs, so an
    oversized payload costs qmcp-mgmt one bounded read and nothing more. The
    refusal text never echoes the payload or the parser's message.
    """
    limit = MAX_REQUEST_BYTES if limit is None else limit
    raw = _read_bounded(getattr(stream, "buffer", stream), limit + 1)
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    if len(raw) > limit:
        raise refuse("request too large")
    if not raw.strip():
        return {}
    try:
        obj = json.loads(raw)
    except (ValueError, RecursionError):
        raise refuse("invalid JSON input") from None
    if not isinstance(obj, dict):
        raise refuse("request must be a JSON object")
    return obj


def acquire_call_slot(caller_name: str, run_dir: str | None = None,
                      limit: int | None = None) -> int:
    """Take one of the caller's `limit` concurrency slots, or refuse.

    Each qrexec call is its own process in qmcp-mgmt, so the slot is an flock on one
    of `limit` files; the kernel releases it when this process exits. Fails
    closed: without the runtime directory there is no limit to enforce, and
    that is reported rather than skipped. The leads' shared pool uses the
    same mechanism under `LEADS_POOL_KEY`, which no qube name can equal.
    """
    base = os.path.join(RUN_DIR if run_dir is None else run_dir, "calls")
    for i in range(MAX_CONCURRENT_CALLS if limit is None else limit):
        path = os.path.join(base, f"{caller_name}.{i}")
        # A slot file removed while this call held it open (`retire_caller`,
        # the gate's sweep) is a slot no other call can see: opened again, the
        # one at the path. Made as every lock file is (`_open_lock_file`: never
        # through a link), so the gate's sweep can remove it once its caller
        # is gone.
        for _ in range(3):
            try:
                fd = _open_lock_file(path)
            except OSError:
                raise refuse("qmcp runtime directory unavailable") from None
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(fd)
                break
            if _is_current(fd, path):
                return fd
            os.close(fd)
    raise refuse("too many concurrent calls")


#: The per-qube lock: a service that operates a qube holds it from its check
#: to its effect, and so do the commands `fleet._with_qube_lock` serves and the
#: restore check's, so a call already past its check lands before such a
#: command acts, unless the command went on without the lock.
QUBE_LOCK_SUBDIR = "qubes"
#: How long a service waits for a qube's lock before it refuses.
QUBE_WAIT_S = 30.0
#: How long an operator command waits. One that takes authority away goes on
#: without the lock after this (and guard and revoke wait again after).
OPERATOR_WAIT_S = 60.0
BUSY_REFUSAL = {"ok": False, "error": "busy: the qube is being changed; try again"}


class QubeBusy(Exception):
    """A qube's lock was held past the wait."""


def qube_lock_path(name: str, run_dir: str | None = None) -> str:
    return os.path.join(RUN_DIR if run_dir is None else run_dir, QUBE_LOCK_SUBDIR,
                        f"{name}.lock")


def queue_path(lock_path: str) -> str:
    """The turnstile beside a lock file: a qube's or the create lock's
    `x.lock` -> `x.queue`; any other lock (a caller's acting lock) gets
    `.queue` appended. A turnstile always ends in `.queue` and a lock never
    does, so no name can make one file the other's."""
    return lock_path[:-len(".lock")] + ".queue" if lock_path.endswith(".lock") \
        else lock_path + ".queue"


def _open_lock_file(path: str) -> int:
    """Open (creating it, never through a link) a lock file the services and
    the operator's commands share. Raises OSError."""
    return os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)


def _wait_flock(fd: int, deadline: float, step: float, mode: int = fcntl.LOCK_EX) -> bool:
    while True:
        try:
            fcntl.flock(fd, mode | fcntl.LOCK_NB)
            return True
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(step)


def _is_current(fd: int, path: str) -> bool:
    """Whether the open file `fd` is still the one at `path`. A lock file may
    be removed (`retire_caller`, under its lock): a taker that locked the
    removed file holds a lock no later taker can see, so it opens the path
    again. Removal and this check are both made under the lock, so a taker
    that found its file current keeps it until it lets go."""
    try:
        a, b = os.fstat(fd), os.stat(path, follow_symlinks=False)
    except OSError:
        return False
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _take_current(path: str, deadline: float, step: float, mode: int) -> int | None:
    """The lock on the file at `path` as it is once had: its descriptor, or
    None past `deadline`. Raises OSError when it cannot be opened."""
    while True:
        fd = _open_lock_file(path)
        if not _wait_flock(fd, deadline, step, mode):
            os.close(fd)
            return None
        if _is_current(fd, path):
            return fd
        os.close(fd)
        if time.monotonic() >= deadline:
            return None


def take_queued_lock(path: str, timeout: float, step: float, queue: bool,
                     mode: int = fcntl.LOCK_EX) -> int | None:
    """A lock taken through its turnstile (`queue_path`): its descriptor, or
    None when it was not had within `timeout`. Raises OSError when a file
    cannot be opened.

    flock is not fair, so a caller that keeps calls in flight could hold a
    lock off the operator for as long as it liked. The turnstile ends that:
    every taker passes through it first, and a `queue` taker (an operator's
    command, the restore check) keeps it while it waits for the lock, so a
    call that arrives after it waits behind it; a call already past the
    turnstile goes first, and there are at most as many of those as the
    callers that reach the qube have slots. A service passes straight through: it never holds the
    turnstile while it waits, so services never queue behind each other.
    `mode`: the lock itself is taken shared (`fcntl.LOCK_SH`) by the calls
    that hold a caller's acting lock, and exclusively by everyone else. A
    file removed while it was waited on is opened again (`_take_current`)."""
    deadline = time.monotonic() + timeout
    qfd = _take_current(queue_path(path), deadline, step, fcntl.LOCK_EX)
    if qfd is None:
        return None
    try:
        if not queue:
            os.close(qfd)
            qfd = None
        return _take_current(path, deadline, step, mode)
    finally:
        if qfd is not None:
            os.close(qfd)


def acquire_qube_lock(name: str, timeout: float | None = None,
                      queue: bool = False) -> int | None:
    """The lock of the qube `name`: its descriptor, or None when it was held
    past `timeout`. Released when the descriptor is closed, or the process
    exits. `queue`: an operator's command, which waits in the qube's
    turnstile, so calls arriving after it wait behind it (`take_queued_lock`).

    Taken only on a qube the caller may already see: a service resolves the
    qube first and checks again under the lock, so a name outside its reach
    never waits on a lock an operator command holds, and contention is no
    oracle over names. The services and the operator's commands share the
    files (one user runs both in qmcp-mgmt; the gate's units too); the
    directory is made here when it is missing. Raises `Refusal` when the lock cannot be opened at
    all: a lock that cannot be opened never lets a service, or a command that
    grants authority, go on."""
    if not valid_qube_name(name):
        raise Refusal(NOT_FOUND)
    path = qube_lock_path(name)
    try:
        os.mkdir(os.path.dirname(path), 0o700)
    except FileExistsError:
        pass
    except OSError:
        raise refuse("qmcp runtime directory unavailable") from None
    try:
        return take_queued_lock(path, QUBE_WAIT_S if timeout is None else timeout, 0.05, queue)
    except OSError:
        raise refuse("qmcp runtime directory unavailable") from None


def acting_lock_path(caller: str, run_dir: str | None = None) -> str:
    """The caller's acting lock, beside its call slots (`<caller>.<i>`), so
    no name makes one file the other; its turnstile is `<caller>.acting.queue`."""
    return os.path.join(RUN_DIR if run_dir is None else run_dir, "calls", f"{caller}.acting")


def hold_acting(caller: str, timeout: float | None = None) -> int:
    """The caller's acting lock, shared: every call that changes a qube
    holds it from the moment its caller is checked again under a qube's lock or the create lock to its
    reply, so a call is either checked after a command that takes the
    caller's authority away (and refused), or finished before that command
    goes on (`drain_caller`). Through the lock's turnstile, so a caller cannot
    keep its acting lock held by overlapping its own calls: once a drain waits,
    each new call waits behind it. Raises `Refusal`: busy when it was not had
    within `timeout`, the runtime directory when it cannot be opened."""
    try:
        fd = take_queued_lock(acting_lock_path(caller),
                              QUBE_WAIT_S if timeout is None else timeout, 0.05, False,
                              fcntl.LOCK_SH)
    except OSError:
        raise refuse("qmcp runtime directory unavailable") from None
    if fd is None:
        raise Refusal(BUSY_REFUSAL)
    return fd


def drain_caller(caller: str, timeout: float | None = None) -> int | None:
    """The caller's acting lock, exclusive, for a command that takes the
    caller's authority away: it waits for every call of the caller already
    past its check, and while it holds the lock, a call reaching its check
    waits and is then checked against what the command left. The descriptor,
    or None when a call still held it after `timeout`. It waits in the lock's
    turnstile, so only the calls already past it hold it off. Raises OSError
    when the lock cannot be opened."""
    return take_queued_lock(acting_lock_path(caller),
                            OPERATOR_WAIT_S if timeout is None else timeout, 0.05, True)


def open_run_file(path: str, flags: int = os.O_RDONLY, mode: int = 0o600) -> int:
    """An fd on one of qmcp's state files, opened as a file qmcp trusts must
    be: never through a link at its name, never
    blocking on a FIFO, never a terminal, and refused unless it is a plain file
    (a device or a FIFO planted at the name is not one). `flags` may add
    O_RDWR, O_WRONLY, O_CREAT, O_TRUNC. Raises OSError."""
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY, mode)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, f"{path} is not a plain file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_run_file(path: str, limit: int = 4096) -> str:
    """A record under `RUN_DIR`: never through a link, never a FIFO or device (opened non-blocking, then
    required to be a plain file), at most `limit` bytes, as UTF-8. Raises
    OSError (FileNotFoundError when absent) or ValueError."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, f"{path} is not a plain file")
        return os.read(fd, limit).decode("utf-8")
    finally:
        os.close(fd)


def write_run_file(path: str, text: str) -> None:
    """Replace a record under `RUN_DIR` in one rename: written to a temporary file created afresh (never opened through a
    link someone planted at its name, nor one already there), then renamed
    over the record, which replaces a link at that name rather than following
    it. Raises OSError, and leaves no temporary file behind."""
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600)
    try:
        try:
            os.write(fd, text.encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _remove_if_free(path: str) -> str | None:
    """Remove the lock file at `path` under its own lock, exclusive, taken
    without waiting: None when it is gone, or the reason it was left. Never
    made where it is missing. Opened read-only, which is all a lock needs, and
    without blocking, so a FIFO planted under a lock's name never holds the pass up
    (it is left: only a regular file is a lock file)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    except OSError as e:
        return f"not opened ({type(e).__name__})"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return "not a lock file"
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return "a call still held it"
        if not _is_current(fd, path):
            return None                 # removed meanwhile
        os.unlink(path)
        return None
    except OSError as e:
        return f"not removed ({type(e).__name__})"
    finally:
        os.close(fd)


def retire_caller(caller: str, acting_fd: int, run_dir: str | None = None) -> list:
    """Remove the lock files of a caller that is no principal any more: its
    acting lock and the acting lock's turnstile, and its call slots. Called by
    a command that ended its authority while it still holds `acting_fd`, the
    caller's acting lock taken exclusively (`drain_caller`). [(path, why)] for
    each file left, and nothing it leaves grants anything: every file is only
    a lock, and a caller's authority is its record and badges (`principal`).

    It never waits. The command holds the acting lock (and the create lock),
    and a call holding a slot or passing the turnstile may be waiting for
    either, so a wait here would take locks in the other order; a file in use
    is left, and a reboot clears it.

    Safe against the taker that has the file open meanwhile: each file is
    removed only while this process holds its lock exclusively, and every
    taker checks, once it has a lock, that its file is still the one at the
    path (`_is_current`), and opens the path again when it is not. So no two
    takers ever hold one lock on two files. A call of the caller's that then
    gets the acting lock is checked again against its record and badges
    (`services._recheck`), which the command has already taken away.

    Its counter (`<caller>.refused`) is kept: what it counted is the evidence
    `qmcp check` warns on, and removing it would also give the name a new
    day's share of the audit log."""
    if not valid_qube_name(caller):
        return []
    base = os.path.join(RUN_DIR if run_dir is None else run_dir, "calls")
    left = []
    acting = acting_lock_path(caller, run_dir)
    try:
        if _is_current(acting_fd, acting):
            os.unlink(acting)
    except OSError as e:
        left.append((acting, f"not removed ({type(e).__name__})"))
    for path in [queue_path(acting)] + [os.path.join(base, f"{caller}.{i}")
                                       for i in range(max(MAX_CONCURRENT_CALLS, LEAD_CALLS))]:
        why = _remove_if_free(path)
        if why:
            left.append((path, why))
    return left


def retire_qube_locks(name: str, held=()) -> list:
    """Remove the lock file of a qube qmcp has just removed, and its
    turnstile: [(path, why)] for each file left. `held`: descriptors this
    process may hold the qube's lock on (a service's `call.fds`); the lock
    file goes under that lock when one of them is it, else under its own,
    taken without waiting. It never waits, so it never delays a remove, and
    a file in use is left (a reboot clears it): every taker checks its file
    is still the one at the path (`_take_current`), and a service checks the
    qube again under the lock and finds it gone, so a file left or removed
    grants nothing. A qube removed outside qmcp keeps its files until the
    gate's next pass (`sweep_qube_locks`). Never
    raises: a remove that landed is never reported as failed for this."""
    if not valid_qube_name(name):
        return []
    path, left = qube_lock_path(name), []
    try:
        mine = next((fd for fd in held if _is_current(fd, path)), None)
        if mine is not None:
            try:
                os.unlink(path)
            except OSError as e:
                left.append((path, f"not removed ({type(e).__name__})"))
        elif (why := _remove_if_free(path)):
            left.append((path, why))
        if (why := _remove_if_free(queue_path(path))):
            left.append((queue_path(path), why))
    except Exception as e:
        left.append((path, type(e).__name__))
        print(f"qmcp: the lock files of the removed qube {name} were left "
              f"({type(e).__name__})", file=sys.stderr)
    return left


#: Where the files go that the services and the passes create or remove
#: beside the lock directories (calls/ and qubes/): the audit-dropped counter,
#: the restore check's failure records and the store's locks.
STATE_SUBDIR = "state"


def state_dir(run_dir: str | None = None) -> str:
    return os.path.join(str(RUN_DIR if run_dir is None else run_dir), STATE_SUBDIR)


def state_dir_ready() -> None:
    """The state directory, which tmpfiles declares; made here when a boot or
    a test has not."""
    try:
        os.makedirs(state_dir(), 0o700, exist_ok=True)
    except OSError:
        pass        # the open that needs it fails then, and says so


_SLOT_RE = re.compile(r"\A(.+)\.([0-9]{1,2})\Z")


def _listed_names(app) -> set | None:
    """Every name qubesd lists, read from qubesd itself (`admin.vm.List`),
    not from the client's cache, which lags a new disposable. None when the
    list cannot be read, or reads without dom0: qubesd's list always holds
    dom0, so a reply without it is not that list. This catches no reply cut
    short after dom0 (qubesd sorts the names, so dom0 sits mid-list); a wrong
    list costs nothing, since only a free file is removed and every taker
    checks its file is still the one at the path."""
    try:
        raw = app.qubesd_call("dom0", "admin.vm.List").decode(errors="replace")
    except Exception:
        return None
    live = {line.split(" ", 1)[0] for line in raw.splitlines() if line.strip()}
    return live if "dom0" in live else None


def _caller_of_call_file(f: str) -> str | None:
    """The caller a lock file under `calls/` belongs to: a call slot
    (`<caller>.<i>`), its acting lock (`<caller>.acting`) or that lock's
    turnstile (`<caller>.acting.queue`). None for anything else, the counter
    (`<caller>.refused`) and the leads' pool (`@leads.<i>`, no qube name)
    included. Only the one suffix each writer adds is taken off, so a qube
    whose name holds a dot (`ai-x.0`) never reads as another (`ai-x`)."""
    for suffix in (".acting.queue", ".acting"):
        if f.endswith(suffix):
            name = f[:-len(suffix)]
            return name if valid_qube_name(name) else None
    m = _SLOT_RE.match(f)
    if m and int(m.group(2)) < max(MAX_CONCURRENT_CALLS, LEAD_CALLS) \
            and valid_qube_name(m.group(1)):
        return m.group(1)
    return None


def sweep_qube_locks(app) -> int:
    """Remove the runtime lock files of names that are no longer qubes: a
    disposable qubesd removed itself after a kill, a qube removed outside
    qmcp (`qvm-remove`). Run by every pass of the gate's timer; the number of
    names whose files it removed, counted once per kind of file. Two kinds:
    a qube's lock and turnstile under `qubes/`; and, under `calls/`, the call slots, acting lock
    and acting turnstile of a caller that is no qube any more (a lead
    removed by hand). Never a caller's counter (`<caller>.refused`): it is
    that principal's day of the audit budget and the evidence `qmcp check`
    warns on, and removing it would give the name a new day's share, so it
    stays until the operator removes it or a reboot does (as
    `retire_caller` keeps it). Nothing under `calls/` while `/etc/qmcp/hub`
    does not read, and never the hub's files.

    A name is gone only when qubesd's own list reads and does not hold it: a
    list that cannot be read, or reads without dom0 (then it is not qubesd's
    list), removes nothing. A list that is wrong some other way costs
    nothing: only a free file is removed, and every taker re-checks it. A file
    a call holds is left for the next pass, and one whose name
    is a qube is never touched. Each file goes only under its own lock,
    taken without waiting (`_remove_if_free`), and every taker checks, once
    it has a lock, that its file is still the one at the path, so a qube or
    a caller of that name made meanwhile takes a new file and nothing is
    held on two. Never raises, and writes no audit line: it changes nothing a
    principal or the operator did."""
    try:
        live = _listed_names(app)
        if live is None:
            return 0
        swept = 0
        names = set()
        try:
            files = os.listdir(os.path.join(RUN_DIR, QUBE_LOCK_SUBDIR))
        except OSError:
            files = []
        for f in files:
            for suffix in (".lock", ".queue"):
                if f.endswith(suffix) and valid_qube_name(f[:-len(suffix)]):
                    names.add(f[:-len(suffix)])
        for name in sorted(names - live):
            if not retire_qube_locks(name):
                swept += 1
        hub = read_hub()
        if hub is None:
            return swept
        calls = os.path.join(RUN_DIR, "calls")
        try:
            files = os.listdir(calls)
        except OSError:
            files = []
        by_caller: dict = {}
        for f in files:
            caller = _caller_of_call_file(f)
            if caller is not None and caller != hub and caller not in live:
                by_caller.setdefault(caller, []).append(os.path.join(calls, f))
        for caller in sorted(by_caller):
            left = [why for why in (_remove_if_free(p) for p in sorted(by_caller[caller])) if why]
            if not left:
                swept += 1
        return swept
    except Exception as e:
        print(f"qmcp: the sweep of runtime lock files stopped ({type(e).__name__})",
              file=sys.stderr)
        return 0


class qube_lock:
    """`with core.qube_lock(name) as held:` for an operator command, which
    waits in the qube's turnstile (`take_queued_lock`). `must`:
    a command that grants authority refuses (`QubeBusy`) when the lock is held
    past the wait; one that only takes authority away goes on without it
    (`held` False) and says so."""

    def __init__(self, name: str, must: bool = True, timeout: float | None = None) -> None:
        self.name, self.must = name, must
        self.timeout = OPERATOR_WAIT_S if timeout is None else timeout
        self.fd = None

    def __enter__(self) -> bool:
        self.fd = acquire_qube_lock(self.name, self.timeout, queue=True)
        if self.fd is None and self.must:
            raise QubeBusy(f"'{self.name}' is being changed by a call or another command "
                           f"(its lock was held for {self.timeout:.0f}s); try again")
        return self.fd is not None

    def __exit__(self, *exc) -> bool:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        return False


# ------------------------------------------------------------------ the states

def _gone_or_unreadable(vm, what: str) -> Unreadable:
    """The answer to a read of `vm` that failed. qmcp-mgmt is refused a qube
    that left its sight (removed, or out of its scope since) exactly as qubesd
    fails a read, so the read alone cannot say which: qubesd's own list,
    read afresh, does. A qube it no longer lists is `Gone` (skipped where the
    fleet is counted); a listed one, or a list that does not read, is a read
    that failed."""
    live = _listed_names(getattr(vm, "app", None)) if getattr(vm, "app", None) is not None \
        else None
    if live is not None and name_of(vm) not in live:
        return Gone(f"{name_of(vm)} no longer exists")
    return Unreadable(f"cannot read {what} of {name_of(vm)}")


def tags_of(vm) -> set:
    """A qube's tags, one qubesd read. Raises `Unreadable`: tags that could
    not be read are not "no tags", which would read as outside AI space,
    unguarded and wearing no badge. dom0 has none qmcp reads, and qmcp-mgmt
    may not read its tags: qubesd's filtered list always holds dom0, so every
    whole-fleet pass would otherwise be refused there. Its class comes with
    the list, so that answer is no call; a class that does not read leaves
    the tags to be read, and to decide."""
    try:
        if klass_of(vm) == "AdminVM":
            return set()
    except Unreadable:
        pass
    try:
        return set(vm.tags)
    except KeyError:
        raise Gone(f"{name_of(vm)} no longer exists") from None
    except Exception:
        raise _gone_or_unreadable(vm, "the tags") from None


def ref_name(value):
    """The name a property's value refers to (a qube, a label), or None for
    none: qubesadmin gives an object with a `name`, a test a plain string."""
    if value is None:
        return None
    return str(getattr(value, "name", value))


def fresh(domains):
    """`app.domains`, with qubesadmin's cached list dropped, so the next
    look-up asks qubesd."""
    clear = getattr(domains, "clear_cache", None)
    if clear is not None:
        clear()
    return domains


def is_gone(app, name: str) -> bool:
    """True only when qubesd says the qube `name` no longer exists; False
    when that cannot be read either."""
    try:
        return name not in fresh(app.domains)
    except Exception:
        return False


def name_of(vm) -> str:
    """A qube's name, for messages. qubesadmin keeps it on the object (its
    `name` property returns the name it was made with), so it is no qubesd
    read."""
    try:
        return str(vm.name)
    except Exception:
        return "?"


def in_scope(vm) -> bool:
    return UMBRELLA in tags_of(vm)


def klass_of(vm) -> str:
    try:
        return vm.klass
    except Exception:
        raise Unreadable(f"cannot read the class of {name_of(vm)}") from None


#: Classes without a network (Qubes' NetVMMixin): no `netvm`, no
#: `provides_network`, no `default_dispvm` either for a RemoteVM.
NO_NETWORK_CLASSES = frozenset({"AdminVM", "RemoteVM"})


def is_netvm(vm) -> bool:
    """A qube that provides network, a project proxy included. Raises
    `Unreadable` when that cannot be read: the caller decides which answer is
    the restrictive one. dom0 and a RemoteVM have no such property."""
    if klass_of(vm) in NO_NETWORK_CLASSES:
        return False
    try:
        return bool(vm.provides_network)
    except Exception:
        raise Unreadable(f"cannot read whether {name_of(vm)} provides network") from None


def is_gateway(vm, tags=None) -> bool:
    """A qube that provides network and is no project proxy: a router, which
    AI space never operates. A proxy is one only in the form qmcp-mgmt makes it
    (`proxy_form`); a stray badge, on a qube outside AI space, in no slot or
    two, or on a lead, exempts nothing. `tags`, when the caller read them
    already. Raises `Unreadable` when either read fails."""
    if not is_netvm(vm):
        return False
    return not proxy_form(tags_of(vm) if tags is None else tags)


def proxy_form(tags) -> bool:
    """The badges of a project proxy as qmcp-mgmt makes one: `PROXY` and the
    umbrella on a member of exactly one slot that is no lead."""
    return (PROXY in tags and UMBRELLA in tags and len(projects.member_slots(tags)) == 1
            and projects.LEAD not in tags and not projects.lead_slots(tags))


def proxy_problem(app, name, slot: str, roots) -> str | None:
    """Why the qube `name` cannot be the network of a qube of `slot`, or None:
    it must be a proxy of `slot` in AI space (a member, not a lead) that
    provides network, and so must every qube above it, up to one on a network
    in `roots` (what that slot may use: its worker list, or for p00 the
    enrolled gateways) or on none. A read that fails is a problem, never an
    answer."""
    seen, here = set(), name
    for _ in range(PROXY_DEPTH):
        if here in seen:
            return f"the chain above {name} loops at {here}"
        seen.add(here)
        vm = lookup(app, here)
        try:
            if vm is None:
                return f"{here} does not exist"
            tags = tags_of(vm)
            if not proxy_form(tags) or projects.member_slots(tags) != {slot}:
                return f"{here} is not a proxy of {slot}"
            if tags & {QUARANTINE, projects.BLOCKED}:
                # A start of a qube behind it would start it: qubesd starts
                # a client's network first.
                return f"{here} is held or blocked"
            if not is_netvm(vm):
                return f"{here} does not provide network"
            up = netvm_of(vm)
        except Unreadable as e:
            return str(e)
        if up is None or up in roots:
            return None
        here = up
    return f"the chain above {name} is longer than {PROXY_DEPTH}"


def is_dvmt(vm) -> bool:
    """A disposable template. Only an AppVM or a StandaloneVM can be one; for
    those the flag is read, and a failed read raises `Unreadable`."""
    if klass_of(vm) not in ("AppVM", "StandaloneVM"):
        return False
    try:
        return bool(vm.template_for_dispvms)
    except Exception:
        raise Unreadable(f"cannot read whether {name_of(vm)} is a disposable template") from None


def is_template(vm) -> bool:
    """A TemplateVM or a disposable template. Raises `Unreadable`."""
    return klass_of(vm) == "TemplateVM" or is_dvmt(vm)


def template_of(vm):
    """The qube's template (a disposable's is its disposable template), or None
    for a class that has none. Raises `Unreadable`."""
    if klass_of(vm) not in ("AppVM", "DispVM"):
        return None
    try:
        return vm.template
    except Exception:
        raise Unreadable(f"cannot read the template of {name_of(vm)}") from None


def netvm_of(vm):
    """The qube's network's name, or None for none (dom0 and a RemoteVM have no
    network). Raises `Unreadable`: a failed read is never "no network"."""
    if klass_of(vm) in NO_NETWORK_CLASSES:
        return None
    try:
        ref = vm.netvm
    except Exception:
        raise Unreadable(f"cannot read the network of {name_of(vm)}") from None
    return ref_name(ref)


def default_dispvm_of(vm):
    """The qube's default disposable template, or None. Every local class has
    the property, so a failed read is never an absence: it raises
    `Unreadable`. A RemoteVM has none."""
    if klass_of(vm) == "RemoteVM":
        return None
    try:
        return vm.default_dispvm
    except Exception:
        raise Unreadable(f"cannot read the default disposable template of {name_of(vm)}") from None


#: A qube's own qube-valued properties besides its template, default
#: disposable template and network, any of which makes qubesd refuse to
#: remove the qube it names.
SERVICE_QUBE_PROPS = ("management_dispvm", "guivm", "audiovm")


def service_qubes_of(vm) -> list:
    """The values of `SERVICE_QUBE_PROPS` the qube has (a class may lack one:
    `property_list()` says which), None where one is unset. A failed read,
    of the list or of a value, raises `Unreadable`: never an absence."""
    try:
        have = set(vm.property_list())
    except Exception:
        raise Unreadable(f"cannot read the properties of {name_of(vm)}") from None
    out = []
    for prop in SERVICE_QUBE_PROPS:
        if prop not in have:
            continue
        try:
            out.append(getattr(vm, prop))
        except Exception:
            raise Unreadable(f"cannot read the {prop} of {name_of(vm)}") from None
    return out


def is_guarded(vm, tags=None) -> bool:
    """Guarded = badged by the operator, or a gateway (always guarded; a
    project proxy is no gateway). A read that fails counts as guarded, so it
    never makes a qube operable."""
    try:
        tags = tags_of(vm) if tags is None else tags
        return GUARDED in tags or is_gateway(vm, tags)
    except Unreadable:
        return True


def lookup(app, name):
    """The qube called `name`, or None. Never raises."""
    if not valid_qube_name(name):
        return None
    try:
        if name not in app.domains:
            return None
        return app.domains[name]
    except Exception:
        return None


def tag_read_by_name(app, name, method: str, *args) -> bytes:
    """A tag read of the qube called `name` (`admin.vm.tag.List` or `.Get`),
    one qubesd call. Raises what the read raised.

    A qube outside `qmcp-mgmt`'s scope and a name no qube carries are both
    refused by the policy daemon before qubesd runs (qrexec turns a missing
    target into `@default`, which no line of `qmcp-mgmt`'s allows), without
    Qubes' notice (M5's quiet badge-read lines). Measured on Qubes 4.3.2, 200
    calls each, interleaved: a name out of scope and a missing one, medians
    6.3 and 6.5 ms, p90 7.8 and 7.9. A qube in `qmcp-mgmt`'s sight is answered
    by qubesd, which costs more: measured on Qubes 4.3.2, 2026-12-23,
    medians 10.94 against 7.63 ms at the qrexec level, but at the service level (a lead's
    GetPropertyAIManaged, the same refusal either way) 110.79 against
    108.44 ms, p90 126 and 125, P(in sight slower) 0.60: lost in the service's
    own time. Not equalised; re-measure if a service gets much faster."""
    return app.qubesd_call(name, method, *args)


def in_ai_space_by_name(app, name) -> bool:
    """Is the qube called `name` in AI space? One by-name call either way.

    A qube outside AI space must answer as a missing one does. One call to
    `admin.vm.tag.Get` either way, never a domain-list shortcut (measured on
    2026-10-01 at ~0.7 ms apart): it answers "1"/"0" for a qube in sight, and
    the policy refuses a missing one and one out of scope alike. What the
    call costs for a qube in sight against a missing name: `tag_read_by_name`.
    """
    if not valid_qube_name(name):
        return False
    try:
        return tag_read_by_name(app, name, "admin.vm.tag.Get", UMBRELLA).strip() == b"1"
    except Exception:
        return False


def _resolve(app, name, refusal: "Refusal"):
    """The VM object for `name`, which must be in AI space, else `refusal`.

    The by-name check decides; the object is fetched only for a qube already
    known to be in AI space, and re-checked, since its tags may have changed
    in between.
    """
    if not in_ai_space_by_name(app, name):
        raise refusal
    vm = lookup(app, name)
    try:
        if vm is None:
            raise refusal
        tags = tags_of(vm)
        if UMBRELLA not in tags:
            raise refusal
    except Unreadable:
        raise refusal from None
    return vm


def is_member(vm, slot: str) -> bool:
    """In AI space, wearing `slot`'s member badge, and not a lead. Raises
    `Unreadable`."""
    tags = tags_of(vm)
    return (UMBRELLA in tags and projects.member_badge(slot) in tags
            and projects.LEAD not in tags)


def member_by_name(app, name, slot: str) -> bool:
    """Is the qube called `name` a member of `slot`? One by-name call either
    way, for the same reason as `in_ai_space_by_name`: a lead must not tell a
    qube of another project, or of the hub, from a missing name (what the call
    costs either way: `tag_read_by_name`)."""
    if not valid_qube_name(name):
        return False
    try:
        return tag_read_by_name(app, name, "admin.vm.tag.Get",
                                projects.member_badge(slot)).strip() == b"1"
    except Exception:
        return False


def _resolve_member(app, name, slot: str, refusal: "Refusal"):
    if not member_by_name(app, name, slot):
        raise refusal
    vm = lookup(app, name)
    try:
        if vm is None or not is_member(vm, slot):
            raise refusal
    except Unreadable:
        raise refusal from None
    return vm


def visible(vm, who: "Principal | None", tags=None) -> bool:
    """May `who` see this qube in a list, a read or a reference? `tags`, when
    the caller read them already.

    The hub sees AI space. A lead sees its members, its approved templates and
    its worker networks, all inside AI space. A qube whose tags cannot be read
    is not seen."""
    if tags is None:
        try:
            tags = tags_of(vm)
        except Unreadable:
            return False
    if UMBRELLA not in tags:
        return False
    if who is None or who.is_hub():
        return True
    p = who.project
    name = name_of(vm)
    return (projects.member_badge(p.slot) in tags and projects.LEAD not in tags) \
        or name in p.templates or name in p.named_networks()


def operand(app, name, who: Principal):
    """A qube the caller is about to operate: it must be managed, and for a
    lead, a member of its project.

    Missing and out of scope collapse to one answer, in content and in the
    calls made (their cost: `tag_read_by_name`). The caller is never its own object: the
    hub is never in AI space and a lead is never a member, so that refusal
    fires only on a misconfigured fleet, which `qmcp check` reports. A guarded
    qube gets its own refusal: it is already visible in the list, so saying
    why costs nothing. So does a blocked qube (`qmcp-blocked`: being born or
    revoked): no service starts, changes or clones one, as the rulebook lets
    nothing reach one.
    """
    if who.is_hub():
        vm = _resolve(app, name, Refusal(NOT_FOUND))
    else:
        vm = _resolve_member(app, name, who.slot, Refusal(NOT_FOUND))
    if name == who.name:
        raise Refusal(NOT_FOUND)
    try:
        tags = tags_of(vm)
    except Unreadable:
        raise Refusal(GUARDED_REFUSAL) from None
    if projects.BLOCKED in tags:
        raise Refusal(BLOCKED_REFUSAL)
    if QUARANTINE in tags:
        raise Refusal(QUARANTINE_REFUSAL)
    if is_guarded(vm, tags):
        raise Refusal(GUARDED_REFUSAL)
    # Another qmcp instance's badge or its hold beside this instance's own
    # (`qmcp check` fails on it): never operated or copied from here, as
    # `reference` never builds on such a qube.
    if names.foreign_scope(tags):
        raise Refusal(FOREIGN_REFUSAL)
    return vm


def readable(app, name, who: Principal):
    """A qube the caller reads: for the hub, managed or guarded; for a lead, a
    member, or one of its approved templates or worker networks (names it
    already knows, so looking them up reveals nothing)."""
    if who.is_hub():
        return _resolve(app, name, Refusal(NOT_FOUND))
    p = who.project
    if name in p.templates or name in p.named_networks():
        return _resolve(app, name, Refusal(NOT_FOUND))
    return _resolve_member(app, name, p.slot, Refusal(NOT_FOUND))


def reference(app, name, what: str, who: Principal):
    """A qube used only as a reference (a template, a disposable template).

    Managed or guarded both qualify; never a qube outside AI space, whatever
    tag it wears. A lead may reference only the templates on its project's
    approved list, decided on the list alone, before any lookup. The refusal
    never echoes the name, so a create is no oracle over names outside AI
    space.
    """
    if not who.is_hub() and name not in who.project.templates:
        raise refuse(f"{what} is not on this project's approved list")
    refusal = refuse(f"{what} must reference an {UMBRELLA} qube")
    vm = _resolve(app, name, refusal)
    # A blocked qube (being born or revoked) is nothing to build on: a create
    # from it would make a fresh, unblocked child of a qube not yet settled.
    try:
        tags = tags_of(vm)
    except Unreadable:
        raise refuse(f"{what} must reference an {UMBRELLA} qube") from None
    if projects.BLOCKED in tags:
        raise Refusal(BLOCKED_REFUSAL)
    if QUARANTINE in tags:
        raise Refusal(QUARANTINE_REFUSAL)
    # Another qmcp instance's qube (its AI space, a slot of its, its hold): its
    # AI may have root in it, so nothing of this instance is built on it.
    if names.foreign_scope(tags):
        raise refusal
    return vm


# ------------------------------------------------------------------ the funnel

class Call:
    """One invocation: what the audit line will say about it."""

    __slots__ = ("service", "caller", "principal", "summary", "error_class", "fds", "acting",
                 "landed", "noop")

    def __init__(self, service: str) -> None:
        self.service = service
        self.caller = None
        self.principal = None
        #: Lock descriptors (call slot, create lock) closed after the reply.
        #: A service process would release them on exit anyway; closing them
        #: explicitly keeps the library correct for a long-lived caller.
        self.fds: list = []
        #: Built field by field from parsed request values (names, keys,
        #: actions) and never from the raw request, so a property or feature
        #: VALUE cannot reach the log by omission.
        self.summary: dict = {}
        self.error_class = None
        #: Whether `fds` holds the caller's acting lock (`hold_acting`).
        self.acting = False
        #: This call created a qube (kept, or rolled back since), or may have:
        #: a create failed and a qube of that name exists or cannot be read.
        #: Such a failed call is always logged, past the refusal cap
        #: (`audit.REFUSALS_PER_HOUR`).
        self.landed = False
        #: The call succeeded without changing anything (a value the qube
        #: already had): capped like a failed call, though it answers ok.
        self.noop = False


#: The longest error an audit line keeps (`emit`): a backstop under the fixed
#: phrases, so no text a caller or a qube controls puts a long line on the log.
AUDIT_ERROR_MAX = 256


def _audit_error(call: "Call", payload: dict):
    err = payload.get("error")
    if err is None:
        return None
    err = err if isinstance(err, str) else repr(err)
    return err if len(err) <= AUDIT_ERROR_MAX else err[:AUDIT_ERROR_MAX] + "...(clipped)"


def emit(call: Call, payload: dict, audit: bool, out=None) -> int:
    """The single response funnel: one audit line, one JSON reply.

    Auditing is best-effort — it can never change what the caller sees or
    whether the operation ran. Only state-changing services audit.
    """
    if audit:
        try:
            from qmcp import audit as audit_mod
            audit_mod.audit(call.service, call.caller, call.summary,
                            bool(payload.get("ok")), _audit_error(call, payload),
                            error_class=call.error_class)
        except Exception as e:
            # Best-effort by design (the reply never depends on it); said on
            # stderr, which the service's journal keeps.
            print(f"{call.service}: audit line not written ({type(e).__name__})",
                  file=sys.stderr)
    stream = sys.stdout if out is None else out
    stream.write(json.dumps(payload) + "\n")
    stream.flush()
    return 0 if payload.get("ok") else 1
