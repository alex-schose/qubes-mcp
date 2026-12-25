"""qmcp.audit — the AI-unreachable record of state changes.

Every state-changing qmcp.* call appends one JSON line to the audit log
(/var/log/qmcp/qmcp-audit.log, unless the install's mode below sends it elsewhere), and so does every command of the operator's that
changes something (caller "operator": the command and the names it acts on),
accepting and rejecting the hub's proposals included.

A line carries no link to the one before it. qmcp-mgmt's one user writes the
log and could recompute any chain over it, so a hash chain would prove
nothing a backup of qmcp-mgmt does not. Lines written by earlier releases
still carry `seq`, `prev` and `hash`; they read as any other line, and
nothing checks them.

AI-unreachable by construction: no qmcp.* service reads or writes an
arbitrary path and no policy line exposes this file.

Contracts:
- BEST-EFFORT. `audit()` never raises and never blocks the operation.
- THE CALLER SANITISES the summary: qube names, property and feature KEYS,
  actions. Never a property or feature value.

A line carries `caller` (the qrexec source, or "operator" for the operator's
own commands) and `error_class` (the exception class behind a fixed-vocabulary
error, so the operator can see what the caller was not told). `qmcp audit
rotate` moves the log aside and starts a new one, whose first line names the
file it continues.

In qmcp-mgmt one user runs the services and the operator's commands, and
owns the log. A line that cannot be written is counted (`DROPPED_PATH`), and
`qmcp check` fails on that count.

Where a line goes. The install has one mode (`/etc/qmcp/audit-mode`, written
in qmcp-mgmt): `disk`, the log above; `ram`, a log under /run/qmcp/audit
(the RAM log), gone at shutdown; `none`, no line at all. Every line of the
install goes to that one log. A project that must keep its lines off disk runs in its own
instance whose mode is `ram`, written before that instance's `qmcp setup`.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import stat
import time

#: In its own directory, which qmcp-mgmt keeps on /rw (bind-dirs), with the
#: rotated files beside it.
LOG_PATH = "/var/log/qmcp/qmcp-audit.log"
SCHEMA = 2


def _utc_now_iso() -> str:
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


#: Past this size the hourly rotation (`qmcp-audit.timer`, `auto_rotate`)
#: rotates the log whatever the day, and `qmcp check` warns.
ROTATE_AT_BYTES = 32 * 1024 * 1024
#: The RAM log (install mode ram; tmpfs, qmcp-mgmt's memory) is bounded by
#: size, unlike the log on disk, and at every write to it, not only at the
#: hourly run: past its rotate size it is rotated, and its oldest rotated
#: files are removed while its files together hold more than the bound
#: (`ram_bounds`). The live log is never removed. A flood can so push
#: earlier RAM lines off; a restart of qmcp-mgmt clears them all anyway.
#: The RAM log shares /run with every lock and the call counters, and qmcp-mgmt's /run is small (68 MiB measured on a qmcp-mgmt made
#: as the README says, 2026-12-23): the bound is the smaller of
#: `RAM_KEEP_BYTES` and `1/RAM_SHARE` of that filesystem's size, so a full
#: bound leaves the rest of /run free. The rotate size is a thirty-second of
#: the bound, so a removal takes off little at a time.
RAM_KEEP_BYTES = 64 * 1024 * 1024
RAM_SHARE = 2
RAM_ROTATE_AT_BYTES = RAM_KEEP_BYTES // 32

ROTATE_SERVICE = "qmcp.audit-rotate"
#: The new log's name while a rotation writes it, before it is renamed in.
ROTATING_SUFFIX = ".rotating"
#: What an earlier build wrote beside the log and no release writes now:
#: padding, never a line. `unpruned` leaves it out; `qmcp check` names it.
PAD_LEFTOVER_SUFFIX = ".pad"
#: The hourly rotation and removal by age; `qmcp check` fails while it does
#: not run.
AUDIT_TIMER = "qmcp-audit.timer"


def _locked_log(path: str):
    """The log opened for append and exclusively locked, as a binary file.

    After taking the lock, check the file is still the one at `path`: a
    rotation may have renamed it while this call waited, and a line appended
    to the renamed file would land in a rotated log.
    """
    for _ in range(5):
        # The operator's commands and the services both append here; no link
        # and no FIFO planted at the name is opened, only a plain file.
        fd = _open_run(path, os.O_RDWR | os.O_CREAT | os.O_APPEND)
        f = os.fdopen(fd, "r+b")
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            if os.fstat(f.fileno()).st_ino == os.stat(path).st_ino:
                return f
        except FileNotFoundError:
            pass
        f.close()
    raise OSError("audit log keeps moving")


def _write(f, record: dict) -> None:
    f.seek(0, os.SEEK_END)
    line = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if f.tell():
        # A write cut short (a kill, a full disk) leaves a last line with no
        # newline: the next record starts a line of its own, so it is never
        # glued onto the torn bytes and lost with them.
        f.seek(-1, os.SEEK_END)
        if f.read(1) != b"\n":
            line = b"\n" + line
        f.seek(0, os.SEEK_END)
    f.write(line)
    f.flush()
    os.fsync(f.fileno())


def _append(record: dict, path: str) -> bool:
    try:
        f = _locked_log(path)
    except OSError:
        return False
    try:
        _write(f, record)
        return True
    except Exception:
        return False
    finally:
        f.close()


def _free_aside(path: str, tries: int = 3) -> str:
    """The rotated log's name, `<log>.<UTC time to the second>`, exactly as
    retention matches it. A name already taken (a rotation earlier in the same
    second) waits for the next second rather than adding a suffix no reader
    would match; the caller holds the log's lock, so no other rotation of this
    log can take it meanwhile."""
    import datetime
    import time
    for _ in range(tries):
        now = datetime.datetime.now(datetime.timezone.utc)
        aside = path + "." + now.strftime("%Y%m%dT%H%M%SZ")
        if not os.path.lexists(aside):
            return aside
        time.sleep(1.0 - now.microsecond / 1e6 + 0.01)
    raise FileExistsError(aside)


def rotate(path: str | None = None, caller: str = "operator", over: int | None = None):
    """Keep the log aside and start a new one whose first line names the file
    it continues. Returns the name the old log now has.

    The new log is written in full under a temporary name, the old one is
    linked to its new name, and the new one renamed over the log in one step:
    there is no moment with no file at the log's name, in which a writer
    would create a fresh log without that first line. A writer waiting for
    the old log's lock finds it is no longer the file at the name, and appends
    to the new one (`_locked_log`).

    `over`: rotate only a log still past that many bytes once its lock is
    had, else return None (two writers that both saw it past the size rotate
    it once)."""
    path = LOG_PATH if path is None else path
    f = _locked_log(path)
    tmp = None
    try:
        st = os.fstat(f.fileno())
        if over is not None and st.st_size <= over:
            return None
        aside = _free_aside(path)
        tmp = path + ROTATING_SUFFIX
        # One left by a rotation killed part-way (it was never renamed in) is
        # taken over: this rotation holds the log's lock, so no other is running.
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        nfd = os.open(tmp, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        os.fchmod(nfd, st.st_mode & 0o7777)
        with os.fdopen(nfd, "r+b") as nf:
            record = {"v": SCHEMA, "ts": _utc_now_iso(), "service": ROTATE_SERVICE,
                      "caller": str(caller), "args": {"continues": os.path.basename(aside)},
                      "ok": True, "error": None}
            _write(nf, record)
        os.link(path, aside)
        try:
            os.rename(tmp, path)
        except OSError as e:
            # The log stays the log: the name it was to move to goes again.
            try:
                os.unlink(aside)
            except OSError:
                raise OSError(e.errno, f"{e.strerror}, and {aside} is still a second name of "
                                       f"the live log: remove it (rm {aside})") from e
            raise
        tmp = None
        # Nothing appends to a rotated log again (a writer that waited for
        # the old lock finds the new file at the name): read-only, so an
        # append to it by mistake fails.
        try:
            # By the fd: the aside is the inode this rotation holds, and a
            # chmod by name would follow a link put at that name meanwhile.
            os.fchmod(f.fileno(), st.st_mode & 0o7444)
        except OSError:
            pass
        return aside
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        f.close()


#: Lines that could not be written are counted here, on qmcp-mgmt's /rw
#: (bind-dirs), so a restart of qmcp-mgmt does not erase the only evidence of
#: the gap: `qmcp check` fails while it exists. Created by the first failure
#: and removed by the operator, never by qmcp. When it cannot be written (the
#: disk is what is full) the count goes to `dropped_fallback()`, on /run,
#: which a full disk does not fill and a restart does clear; `qmcp check`
#: reads both.
DROPPED_PATH = "/var/lib/qmcp/audit-dropped"
DROPPED_FALLBACK_NAME = "audit-dropped"


def dropped_fallback() -> str:
    """The count's place when `DROPPED_PATH` cannot be written: the runtime
    state directory (read at call time, so a test's directory counts)."""
    from qmcp import core
    return os.path.join(str(core.RUN_DIR), "state", DROPPED_FALLBACK_NAME)


def dropped_paths() -> list:
    """The count's files there are now (each may be removed by the operator)."""
    return [p for p in (DROPPED_PATH, dropped_fallback()) if os.path.lexists(p)]


#: A principal's calls that changed nothing (refused, failed, or a feature, or
#: a property set explicitly, set to the value already there) are logged up
#: to this many in each hour of the clock since boot (`_periods`), for each
#: caller; past it they are counted in `<run>/calls/<caller>.refused`, on
#: tmpfs, and `qmcp check` warns while that counts one (a reboot clears it). A
#: failed create that made a qube, or may have, is always logged.
#: Without the cap a compromised principal could fill the log's disk, one
#: failed call at a time, and stop every lead's changes.
REFUSALS_PER_HOUR = 60
REFUSED_SUFFIX = ".refused"


#: Each principal may put this many lines a day (of the clock since boot,
#: `_periods`) on the log for calls that changed something; past it, its state-changing calls are refused
#: before they act (a kill goes on), counted in the same file, not logged. One
#: compromised principal then spends only its own budget. Lines of calls that changed
#: nothing are under the hourly cap above and do not spend it.
AUDIT_LINES_PER_DAY = 20000


def _counter(text: str):
    """A counter's record: its first JSON value. A rewrite cut short between
    its write and its truncate leaves the end of the older, longer text behind
    the new record, which is ignored; an empty file is a fresh counter."""
    text = text.lstrip()
    return json.JSONDecoder().raw_decode(text)[0] if text else {}


def _update(path: str, change):
    """Read-modify-write the caller's counter under its lock. `change(rec)`
    edits the dict and returns the answer. Raises when the counter cannot be
    opened, read or written: each caller decides which way that fails."""
    # Never through a link: the counter is a file of its own, as every lock
    # file under /run/qmcp is.
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        text = fh.read(4096)
        rec = _counter(text)
        if not isinstance(rec, dict):
            raise ValueError("counter is not an object")
        answer = change(rec)
        # Written over the old text, then cut to length: a failure part-way
        # leaves the old counts or the new, never an empty file that reads as
        # a fresh day (the evidence gone, the budget restarted).
        fh.seek(0)
        fh.write(json.dumps(rec, sort_keys=True) + "\n")
        fh.flush()
        fh.truncate()
        return answer


def _boot_clock() -> float:
    """Seconds since qmcp-mgmt booted, which nothing can set."""
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def _periods(now: str | None = None) -> tuple:
    """(day, hour): the periods the daily budget and the hourly cap count in.
    Counted on the clock since boot, which no one sets and which only moves
    forward, never on the wall clock: a wall clock stepped back would give a
    principal a fresh share, and one stepped forward and corrected would keep
    it refused. The counters live on /run, cleared at every boot, so a period
    is good for a counter's whole life. `now`, an ISO time, is a test's: its
    UTC day and hour."""
    if now is not None:
        return now[:10], now[:13]
    b = _boot_clock()
    return f"boot-day-{int(b // 86400)}", f"boot-hour-{int(b // 3600)}"


def take_refusal(path: str, now: str | None = None) -> bool:
    """Count one call that changed nothing, of the caller whose counter is
    `path`. True when its line may be written (under the cap this hour);
    False when it is counted instead. A counter that cannot be kept logs the
    line: the cap only ever withholds a line it has counted."""
    _, hour = _periods(now)
    stamp = now or _utc_now_iso()

    def change(rec):
        if rec.get("hour") != hour:
            rec["hour"], rec["logged"] = hour, 0
        if int(rec.get("logged", 0)) < REFUSALS_PER_HOUR:
            rec["logged"] = int(rec.get("logged", 0)) + 1
            return True
        rec["unlogged"] = int(rec.get("unlogged", 0)) + 1
        rec["first"] = rec.get("first") or stamp
        return False
    try:
        return _update(path, change)
    except Exception:
        return True


def budget_left(path: str, now: str | None = None) -> bool | None:
    """May this caller still change something today? False once it has spent
    `AUDIT_LINES_PER_DAY`, and then the refusal is counted here. None when the
    counter cannot be kept: a gate, so the caller refuses then too (with its
    own reason), and `qmcp check` fails on a counter that does not read."""
    day, _ = _periods(now)
    stamp = now or _utc_now_iso()

    def change(rec):
        if rec.get("day") == day and int(rec.get("lines", 0)) >= AUDIT_LINES_PER_DAY:
            rec["over"] = int(rec.get("over", 0)) + 1
            rec["over_first"] = rec.get("over_first") or stamp
            return False
        return True
    try:
        return _update(path, change)
    except Exception:
        return None


#: The line a caller's first withheld call of an hour (the cap) or of a day
#: (the budget) leaves on the log: the counter that counts the rest is on
#: tmpfs, which a reboot or an `rm` clears, so the log keeps that they were.
CAPPED_SERVICE = "qmcp.calls-capped"


def first_capped(path: str, kind: str, now: str | None = None) -> str | None:
    """The hour (`kind` "hour") or day ("day") just capped for this caller,
    the first time it is asked in that period, else None: at most one line
    per caller per period. None too when the counter cannot be kept."""
    day, hour = _periods(now)
    period = hour if kind == "hour" else day

    def change(rec):
        key = f"noted_{kind}"
        if rec.get(key) == period:
            return None
        rec[key] = period
        return period
    try:
        return _update(path, change)
    except Exception:
        return None


def budget_spent(path: str, now: str | None = None) -> bool:
    """Has this caller spent today's share? Read only, under the counter's
    lock; a counter that does not read counts as spent. For a kill, which acts
    whatever the answer: it decides only whether its line is capped."""
    day, _ = _periods(now)
    try:
        with open(path, encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
            text = fh.read(4096)
    except FileNotFoundError:
        return False
    except (OSError, UnicodeDecodeError):
        return True
    try:
        rec = _counter(text)
        return rec.get("day") == day and int(rec.get("lines", 0)) >= AUDIT_LINES_PER_DAY
    except Exception:
        return True


def spend(path: str, now: str | None = None) -> None:
    """One line of a call that changed something, against the day's budget.
    Best-effort: a counter that cannot be kept is caught by `budget_left`."""
    day, _ = _periods(now)

    def change(rec):
        if rec.get("day") != day:
            rec["day"], rec["lines"] = day, 0
        rec["lines"] = int(rec.get("lines", 0)) + 1
    try:
        _update(path, change)
    except Exception:
        pass


def counters(calls_dir: str, now: str | None = None) -> list:
    """[(caller, record or None)] for every caller's counter; None for one
    that does not read."""
    out = []
    try:
        names = sorted(os.listdir(calls_dir))
    except OSError:
        return out
    for fn in names:
        if not fn.endswith(REFUSED_SUFFIX):
            continue
        try:
            with os.fdopen(_open_run(os.path.join(calls_dir, fn)),
                           encoding="utf-8") as fh:
                # Under the writers' lock, shared: `_update` truncates before
                # it writes, and an unlocked read could catch the gap.
                fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
                text = fh.read(4096)
            rec = _counter(text)
            if not isinstance(rec, dict):
                raise ValueError
        except Exception:
            rec = None
        out.append((fn[:-len(REFUSED_SUFFIX)], rec))
    return out


def unlogged_refusals(calls_dir: str) -> list:
    """[(caller, count or None, first)] for every counter that withheld a
    line; count None for one that does not read."""
    out = []
    for caller, rec in counters(calls_dir):
        if rec is None:
            out.append((caller, None, None))
        elif int(rec.get("unlogged", 0) or 0):
            out.append((caller, int(rec["unlogged"]), rec.get("first")))
    return out


def spent_budgets(calls_dir: str, now: str | None = None) -> list:
    """[(caller, lines today, refused past the budget, first such refusal)]
    for every caller that reached its daily budget today or was refused for it
    since its counter was made."""
    day, _ = _periods(now)
    out = []
    for caller, rec in counters(calls_dir):
        if rec is None:
            continue
        today = int(rec.get("lines", 0) or 0) if rec.get("day") == day else 0
        over = int(rec.get("over", 0) or 0)
        if today >= AUDIT_LINES_PER_DAY or over:
            out.append((caller, today, over, rec.get("over_first")))
    return out


def dropped(path: str | None = None):
    """(lines not written, first time) from the marker, or None without one;
    (None, None) for a marker that does not read. Without `path`, the persistent
    marker and the fallback on /run together: the counts added, the earlier
    first time."""
    paths = [DROPPED_PATH, dropped_fallback()] if path is None else [path]
    count, first, found = 0, None, False
    for p in paths:
        try:
            rec = _counter(_read_run(p))
            # An empty marker: made, then its first write failed (the disk
            # full), and the count went to the fallback. It still says a gap.
            n, when = (0, None) if rec == {} else (int(rec["count"]), str(rec["first"]))
        except FileNotFoundError:
            continue
        except Exception:
            return None, None
        found = True
        count += n
        if when is not None:
            first = when if first is None else min(first, when)
    return (count, first or "unknown") if found else None


def _note_dropped() -> None:
    """Count a line that was not written, on the persistent marker, or on the
    fallback when that cannot be written. Best-effort: it never raises."""
    for path in (DROPPED_PATH, dropped_fallback()):
        if _count_dropped(path):
            return


def _count_dropped(path: str) -> bool:
    try:
        fd = _open_run(path, os.O_RDWR | os.O_CREAT)
        with os.fdopen(fd, "r+", encoding="utf-8") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                rec = _counter(fh.read(4096))
                count, first = int(rec.get("count", 0)), str(rec.get("first") or _utc_now_iso())
            except Exception:
                count, first = 0, _utc_now_iso()
            # Written over, then cut to length, as the callers' counters are:
            # a failure part-way never leaves an empty marker that reads as none.
            fh.seek(0)
            fh.write(json.dumps({"count": count + 1, "first": first}) + "\n")
            fh.flush()
            fh.truncate()
            os.fsync(fh.fileno())
        return True
    except Exception:
        return False


# ------------------------------------------------------------------ where a line goes

#: The install's mode: one word, `disk`, `ram` or `none`. Absent: `disk`.
MODE_PATH = "/etc/qmcp/audit-mode"
MODES = ("none", "ram", "disk")
#: The install's RAM log, under the runtime directory (tmpfs).
RAM_SUBDIR = "audit"
RAM_LOG = "qmcp-audit.log"


def install_mode(path: str | None = None) -> tuple:
    """(mode, problem). Absent: disk. A file that does not read or does not
    hold one of the three words: ram, with the problem (`qmcp check` fails on
    it). The operator may have asked for less than disk, so disk could leak
    what was meant to stay off it, and none would lose the record."""
    path = MODE_PATH if path is None else path
    try:
        with open(path, encoding="ascii") as fh:
            word = fh.read(64).strip()
    except FileNotFoundError:
        return "disk", None
    except (OSError, UnicodeDecodeError) as e:
        return "ram", f"{path} does not read ({type(e).__name__})"
    if word not in MODES:
        return "ram", f"{path} holds neither disk, ram nor none"
    return word, None


def ram_dir() -> str:
    from qmcp import core
    return os.path.join(str(core.RUN_DIR), RAM_SUBDIR)


def ram_path() -> str:
    """The install's RAM log."""
    return os.path.join(ram_dir(), RAM_LOG)


def install_log() -> str | None:
    """The log every line goes to now: the log, the RAM log, or None in
    mode none."""
    mode = install_mode()[0]
    return None if mode == "none" else LOG_PATH if mode == "disk" else ram_path()


def audit(service, caller, summary, ok, error=None, error_class=None,
          path: str | None = None) -> bool:
    """Record one state-changing call on the install's log. Returns True if
    a line was written, or if the mode is none (nothing is meant to be
    written); a line that should have been and was not is counted
    (`DROPPED_PATH`). `path` writes to that file, whatever the mode."""
    try:
        if path is None:
            path = install_log()
            if path is None:
                return True
            if path == ram_path():
                _ram_dir_ready()
    except Exception:
        _note_dropped()
        return False
    written = _audit(service, caller, summary, ok, error, error_class, path)
    if not written:
        _note_dropped()
    elif os.path.dirname(str(path)) == ram_dir():
        _bound_ram(str(path))
    return written


def _ram_dir_ready() -> None:
    """The RAM log's directory, which tmpfiles declares; made here when a
    boot or a test has not."""
    os.makedirs(ram_dir(), 0o700, exist_ok=True)


#: A backstop on a line's `error`: the services clip theirs far shorter
#: (core.emit); an operator's report may be long but never unbounded.
ERROR_MAX_CHARS = 4096


def _clip(error) -> str:
    text = str(error)
    if len(text) <= ERROR_MAX_CHARS:
        return text
    return text[:ERROR_MAX_CHARS] + f" [clipped: {len(text)} characters]"


def _audit(service, caller, summary, ok, error=None, error_class=None,
           path: str | None = None) -> bool:
    try:
        record = {
            "v": SCHEMA,
            "ts": _utc_now_iso(),
            "service": str(service),
            "caller": None if caller is None else str(caller),
            "args": summary if isinstance(summary, dict) else {},
            "ok": bool(ok),
            "error": None if error is None else _clip(error),
        }
        if error_class is not None:
            record["error_class"] = str(error_class)
        return _append(record, LOG_PATH if path is None else path)
    except Exception:
        return False


def ram_logs() -> list:
    """[(name, bytes or None)] of the RAM log and of its rotated files
    (`<name>.log.<UTC time>`), which hold memory too."""
    d = ram_dir()
    try:
        names = sorted(n for n in os.listdir(d)
                       if n.endswith(".log") or re.fullmatch(r".+\.log\.\d{8}T\d{6}Z", n))
    except FileNotFoundError:
        return []
    out = []
    for n in names:
        try:
            out.append((n, os.path.getsize(os.path.join(d, n))))
        except OSError:
            out.append((n, None))
    return out


# ------------------------------------------------------------------ rotation and retention

#: How long a rotated log is kept, in days, or `off` (never removed). Absent:
#: `KEEP_DAYS_DEFAULT`. `qmcp settings set --audit-keep-days`.
KEEP_DAYS_PATH = "/etc/qmcp/audit-keep-days"
KEEP_DAYS_DEFAULT = 90
KEEP_DAYS_MAX = 36500
#: What `qmcp check` reckons a line takes on disk, for the room a full budget
#: needs: 352 bytes measured on the development box (2026-10-17), rounded up.
LINE_BYTES = 400
#: The service and caller of the line a removal leaves.
REMOVE_SERVICE = "qmcp audit remove"
ROTATE_CALLER = "rotate"
_STAMP = "%Y%m%dT%H%M%SZ"
_ROTATED_RE = re.compile(r"\A\d{8}T\d{6}Z\Z")


def keep_days(path: str | None = None):
    """The days a rotated log is kept: an int, "off", or None when the file
    does not read or does not hold one of them. None removes nothing: removing
    evidence is the direction that cannot be undone, so a setting that cannot
    be read keeps everything, and `qmcp check` fails on it."""
    path = KEEP_DAYS_PATH if path is None else path
    try:
        with open(path, encoding="ascii") as fh:
            word = fh.read(64).strip()
    except FileNotFoundError:
        return KEEP_DAYS_DEFAULT
    except (OSError, UnicodeDecodeError):
        return None
    return parse_keep_days(word)


def parse_keep_days(word):
    """An int 1..KEEP_DAYS_MAX or "off" from the operator's text, else None."""
    if word == "off":
        return "off"
    if isinstance(word, str) and re.fullmatch(r"[0-9]{1,5}", word) \
            and 1 <= int(word) <= KEEP_DAYS_MAX:
        return int(word)
    return None


def rotated(path: str | None = None) -> list:
    """[(file name, its time as a datetime)] of the logs rotated from `path`,
    oldest first: exactly `rotate()`'s names, never a wider pattern."""
    import datetime
    path = LOG_PATH if path is None else path
    d, base = os.path.dirname(path) or ".", os.path.basename(path) + "."
    out = []
    try:
        names = os.listdir(d)
    except FileNotFoundError:
        return out
    for n in names:
        stamp = n[len(base):]
        if n.startswith(base) and _ROTATED_RE.match(stamp):
            try:
                when = datetime.datetime.strptime(stamp, _STAMP).replace(
                    tzinfo=datetime.timezone.utc)
            except ValueError:
                continue
            out.append((n, when))
    return sorted(out, key=lambda x: x[1])


def unpruned(path: str | None = None) -> list:
    """The files beside `path` named like a rotated log of it that `rotated()`
    does not list (a hand copy, or another tool's rotation, such as `.1`), and
    that this module does not write either: no retention ever removes them.
    Sorted."""
    path = LOG_PATH if path is None else path
    d, base = os.path.dirname(path) or ".", os.path.basename(path) + "."
    ours = {n for n, _ in rotated(path)} | {os.path.basename(path) + ROTATING_SUFFIX,
                                            os.path.basename(path) + PAD_LEFTOVER_SUFFIX}
    try:
        names = os.listdir(d)
    except FileNotFoundError:
        return []
    return sorted(n for n in names if n.startswith(base) and n not in ours)


def _open_run(path: str, flags: int = os.O_RDONLY) -> int:
    """`core.open_run_file`: no link, no FIFO, a plain file (imported late:
    core imports this module)."""
    from qmcp import core
    return core.open_run_file(path, flags)


def _read_run(path: str) -> str:
    from qmcp import core
    return core.read_run_file(path)


def _first_record(path: str):
    """The log's first record, or None for an empty one. Raises OSError for
    one that does not read, ValueError for a first line that does not parse."""
    with os.fdopen(_open_run(path), "rb") as fh:
        for line in fh:
            if line.strip():
                try:
                    return json.loads(line.decode("utf-8"))
                except RecursionError:
                    raise ValueError("the first line nests too deep") from None
    return None


def _rotation_due(path: str, now) -> bool:
    """Past `ROTATE_AT_BYTES`, or a first record of an earlier UTC day with
    something after it besides a rotation's anchor. A first line that does not
    parse is due too: the break stays in the file it is in."""
    size = os.path.getsize(path)
    if size > ROTATE_AT_BYTES:
        return True
    try:
        first = _first_record(path)
    except ValueError:
        return size > 0
    if first is None:
        return False
    with os.fdopen(_open_run(path), "rb") as fh:
        lines = sum(1 for line in fh if line.strip())
    if first.get("service") == ROTATE_SERVICE and lines == 1:
        return False            # only the anchor of the last rotation
    return str(first.get("ts", ""))[:10] < now.strftime("%Y-%m-%d")


def auto_rotate(now=None) -> tuple:
    """What the hourly timer does: rotate the log when it is due, then remove
    the rotated logs older than the keep-days setting, judged by the time in
    their names, never by their size: a flood must not be able to push the
    record of anyone's earlier actions off the disk.

    Under install mode ram or none nothing is appended to the log, and a
    rotation's anchor would be a line on disk: no rotation then; the removal
    runs in every mode. The RAM log is bounded by size instead
    (`_ram_retention`). Returns (lines, ok): a line per thing done, and False
    when something could not be. A run that did nothing writes nothing; one
    that removed files writes one line naming them, to the install's log."""
    import datetime
    now = now or datetime.datetime.now(datetime.timezone.utc)
    out, ok = [], True
    mode, problem = install_mode()
    if problem:
        out.append(f"not rotated: {problem}")
        ok = False
    elif mode == "disk" and os.path.exists(LOG_PATH):
        try:
            if _rotation_due(LOG_PATH, now):
                out.append(f"rotated: the old log is now {rotate(LOG_PATH, ROTATE_CALLER)}")
        except OSError as e:
            out.append(f"not rotated: {LOG_PATH} ({e.strerror or type(e).__name__})")
            ok = False
    lines, ram_ok = _ram_retention()
    out += lines
    ok = ok and ram_ok
    keep = keep_days()
    if keep is None:
        out.append(f"nothing removed: {KEEP_DAYS_PATH} does not read")
        return out, False
    if keep == "off":
        return out, ok
    removed, failed = [], []
    cutoff = now - datetime.timedelta(days=keep)
    d = os.path.dirname(LOG_PATH) or "."
    for name, when in rotated(LOG_PATH):
        if when >= cutoff:
            continue
        try:
            os.unlink(os.path.join(d, name))
            removed.append(name)
        except FileNotFoundError:
            continue
        except OSError as e:
            failed.append(f"{name} ({e.strerror or type(e).__name__})")
    if removed or failed:
        audit(REMOVE_SERVICE, ROTATE_CALLER,
              {"removed": removed[:32] + ([f"and {len(removed) - 32} more"]
                                          if len(removed) > 32 else []),
               "keep_days": keep}, not failed,
              None if not failed else "not removed: " + ", ".join(failed)[:512])
    out += [f"removed {name}: older than {keep} days" for name in removed]
    out += [f"NOT removed {f}" for f in failed]
    return out, ok and not failed


def _fs_bytes(path: str):
    """The size of the filesystem `path` is on, or None when it does not read."""
    try:
        st = os.statvfs(path)
    except OSError:
        return None
    return st.f_blocks * st.f_frsize


def ram_bounds() -> tuple:
    """(rotate size, bound) of the RAM log, in bytes, from the size of the
    filesystem it is on (/run in qmcp-mgmt): the bound is the smaller of
    `RAM_KEEP_BYTES` and `1/RAM_SHARE` of it, and the rotate size shrinks in
    step. A size that does not read leaves the constants."""
    from qmcp import core
    d = ram_dir()
    size = _fs_bytes(d if os.path.isdir(d) else str(core.RUN_DIR))
    keep = RAM_KEEP_BYTES if size is None else min(RAM_KEEP_BYTES, size // RAM_SHARE)
    rotate_at = max(1, min(RAM_ROTATE_AT_BYTES, RAM_ROTATE_AT_BYTES * keep // RAM_KEEP_BYTES))
    return rotate_at, keep


#: Set while this process bounds the RAM log: the line a removal writes
#: (to that log) does not start a second bounding.
_bounding = False


def _bound_ram(path: str) -> None:
    """After a write to the RAM log `path`: rotate it once past the rotate
    size and remove its oldest rotated files past the bound, as the hourly run
    does, so no hour of flooding can fill /run. Best-effort: never raises; the
    hourly run tries again."""
    global _bounding
    if _bounding:
        return
    _bounding = True
    try:
        rotate_at, keep = ram_bounds()
        try:
            st = os.lstat(path)
            if stat.S_ISREG(st.st_mode) and st.st_size > rotate_at:
                rotate(path, ROTATE_CALLER, over=rotate_at)
        except OSError:
            pass
        _ram_prune(keep)
    except Exception:
        pass
    finally:
        _bounding = False


def _ram_total(d: str) -> int:
    """The bytes the regular files in the RAM log's directory hold. Never
    followed: a link planted there neither counts nor is read through."""
    size = 0
    for n in os.listdir(d):
        try:
            st = os.lstat(os.path.join(d, n))
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            size += st.st_size
    return size


def _ram_prune(keep: int) -> tuple:
    """Remove the RAM log's oldest rotated files while its files together
    hold more than `keep`, under a lock on the directory (one pruner at a
    time, so two never remove one file too many each). The live log is
    never removed. One line names what was removed. Returns (lines, ok)."""
    d = ram_dir()
    try:
        dfd = os.open(d, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return [], True
    removed, failed = [], []
    try:
        fcntl.flock(dfd, fcntl.LOCK_EX)
        for name, _ in rotated(ram_path()):
            if _ram_total(d) <= keep:
                break
            try:
                os.unlink(os.path.join(d, name))
                removed.append(name)
            except FileNotFoundError:
                continue
            except OSError as e:
                # Said, and the next one tried: one that cannot go (a directory
                # planted under its name) must not stop the sweep for good.
                failed.append(f"{name} ({e.strerror or type(e).__name__})")
    finally:
        os.close(dfd)
    if removed or failed:
        global _bounding
        was, _bounding = _bounding, True    # its own line starts no second bounding
        try:
            audit(REMOVE_SERVICE, ROTATE_CALLER,
                  {"removed": removed[:32] + ([f"and {len(removed) - 32} more"]
                                              if len(removed) > 32 else []),
                   "ram_keep_bytes": keep}, not failed,
                  None if not failed else "not removed: " + ", ".join(failed)[:512])
        finally:
            _bounding = was
    out = [f"removed {name}: the RAM log held more than {keep // 1024 ** 2} MiB"
           if keep >= 1024 ** 2 else f"removed {name}: the RAM log held more than {keep} bytes"
           for name in removed]
    out += [f"NOT removed {f}" for f in failed]
    return out, not failed


def _ram_retention() -> tuple:
    """Rotate the RAM log past its rotate size, then remove its oldest
    rotated files past the bound (`ram_bounds`, `_ram_prune`): the hourly
    run's half of what every RAM write also does. Returns (lines, ok)."""
    path = ram_path()
    if not os.path.isdir(ram_dir()):
        return [], True
    rotate_at, keep = ram_bounds()
    out, ok = [], True
    try:
        st = os.lstat(path)
        if stat.S_ISREG(st.st_mode) and st.st_size > rotate_at:
            aside = rotate(path, ROTATE_CALLER, over=rotate_at)
            if aside:
                out.append(f"rotated: the old RAM log is now {aside}")
    except FileNotFoundError:
        pass
    except OSError as e:
        out.append(f"not rotated: {path} ({e.strerror or type(e).__name__})")
        ok = False
    lines, pruned = _ram_prune(keep)
    return out + lines, ok and pruned


def free_bytes(path: str | None = None):
    """The bytes free under `path`'s directory, or None when that cannot be read."""
    path = LOG_PATH if path is None else path
    try:
        st = os.statvfs(os.path.dirname(path) or ".")
    except OSError:
        return None
    return st.f_bavail * st.f_frsize


def room_needed(principals: int, keep) -> int | None:
    """The disk a full budget of every principal for `keep` days takes, or
    None when nothing is ever removed."""
    if not isinstance(keep, int) or isinstance(keep, bool):
        return None
    return principals * AUDIT_LINES_PER_DAY * LINE_BYTES * keep


def status(calls_dir: str, principals, now: str | None = None) -> dict:
    """What `qmcp audit status --json` answers. A value that does not read
    is None, never 0."""
    day, _ = _periods(now)
    mode, problem = install_mode()
    keep = keep_days()

    def size(p):
        try:
            return os.path.getsize(p)
        except FileNotFoundError:
            return 0
        except OSError:
            return None
    d = os.path.dirname(LOG_PATH) or "."
    budgets = []
    for caller, rec in counters(calls_dir):
        lines = None if rec is None else rec.get("lines", 0)
        if rec is not None and rec.get("day") != day:
            today = 0
        elif isinstance(lines, int) and not isinstance(lines, bool) and lines >= 0:
            today = lines
        else:
            today = None                    # a counter that does not read: never 0
        budgets.append({"caller": caller, "lines_today": today, "budget": AUDIT_LINES_PER_DAY})
    return {
        "mode": mode if problem is None else None,
        "keep_days": keep,
        "log": LOG_PATH,
        "log_bytes": size(LOG_PATH),
        "rotated": [{"name": n, "bytes": size(os.path.join(d, n))} for n, _ in rotated(LOG_PATH)],
        "ram": [{"name": n, "bytes": b} for n, b in ram_logs()],
        "free_bytes": free_bytes(LOG_PATH),
        "principals": principals,
        "needed_bytes": None if principals is None else room_needed(principals, keep),
        "budgets": budgets,
    }


def _lines_from_the_end(f, block: int = 65536):
    """The non-empty lines of a binary file, last first, read backwards in
    blocks: what iterating it in text mode gives (UTF-8 with replacement,
    universal newlines, stripped), without reading what comes before the
    lines wanted. A cut at a newline byte never splits a UTF-8 character."""
    f.seek(0, os.SEEK_END)
    pos = f.tell()
    carry = b""
    while pos > 0:
        step = min(block, pos)
        pos -= step
        f.seek(pos)
        segs = (f.read(step) + carry).split(b"\n")
        carry = segs.pop(0)          # may continue in the block before
        for seg in reversed(segs):
            yield from _text_lines(seg)
    yield from _text_lines(carry)


def _text_lines(seg: bytes):
    for part in reversed(seg.decode("utf-8", errors="replace").split("\r")):
        part = part.strip()
        if part:
            yield part


def tail(n: int = 20, path: str | None = None, caller: str | None = None) -> list[dict]:
    """The last `n` records, or with `caller` the last `n` of that caller's
    (a line that does not parse belongs to no caller then). A log that does
    not exist yet has none; one that cannot be read raises, so it is never
    shown as an empty one. Read from the end, as far back as the lines it
    returns: the window reads it on every refresh."""
    path = LOG_PATH if path is None else path
    out = []
    try:
        with os.fdopen(_open_run(path), "rb") as f:
            if n <= 0:
                return []
            for line in _lines_from_the_end(f):
                try:
                    rec = json.loads(line)
                except (ValueError, RecursionError):
                    rec = {"unparseable": line[:200]}
                if caller is not None and (not isinstance(rec, dict)
                                           or rec.get("caller") != caller):
                    continue
                out.append(rec)
                if len(out) == n:
                    break
    except FileNotFoundError:
        return []
    out.reverse()
    return out
