"""qmcp.opfiles — the operator files under /etc/qmcp that `qmcp settings set`
changes: the pool cap, the private-volume cap, birth egress and the audit
log's keep-days. A `qvm-backup` of qmcp-mgmt carries them with the rest of
its state.

Every write under /etc/qmcp here is atomic (a temporary file, fsync, rename)
and happens holding both the project records' lock and the create lock, so no
create and no project command runs while a cap changes. Every path is read at
call time, so a test can point it elsewhere.
"""
from __future__ import annotations

import os

from qmcp import audit, birth, budget, core, projects


class OpFilesError(Exception):
    """A refusal, or a failure part-way. `written` holds the lines of what
    was changed before it (empty: nothing was)."""

    def __init__(self, message: str, written=()):
        super().__init__(message)
        self.written = list(written)


def _paths() -> dict:
    """name -> path, read at call time."""
    return {"pool-cap": budget.CAP_PATH, "private-cap": budget.PRIVATE_CAP_PATH,
            "birth-egress": birth.BIRTH_EGRESS_PATH, "audit-keep-days": audit.KEEP_DAYS_PATH}


#: Every write here is one atomic rename.
_write = projects.write_atomic


def _remove(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def _locks():
    from qmcp import fleet
    return fleet._Exclusive()


# ------------------------------------------------------------------ settings

def settings_set(app, pool_cap=None, private_cap=None, birth_egress=None,
                 audit_keep_days=None) -> list:
    """Change the pool cap, the private-volume cap, birth egress or how long a
    rotated audit log is kept. Each is checked before anything is written, and
    the writes happen under both locks. Returns one line per change."""
    from qmcp import fleet
    if pool_cap is None and private_cap is None and birth_egress is None \
            and audit_keep_days is None:
        raise OpFilesError("nothing to change: give --pool-cap, --private-cap, --birth-egress "
                           "or --audit-keep-days")
    keep = None
    if audit_keep_days is not None:
        keep = audit.parse_keep_days(str(audit_keep_days).strip())
        if keep is None:
            raise OpFilesError(f"--audit-keep-days is a number of days, 1 to "
                               f"{audit.KEEP_DAYS_MAX}, or off")
    pool = None if pool_cap is None else _size(fleet, pool_cap)
    private = None if private_cap is None else _size(fleet, private_cap)
    egress = None
    if birth_egress is not None:
        egress = str(birth_egress).strip()
        if egress != "none" and not core.valid_qube_name(egress):
            raise OpFilesError(f"'{egress}' is not a qube name")
    paths = _paths()
    out = []
    with _locks():
        if egress is not None and egress != "none":
            # Enrolled AND still qualifying (the firewall marker, no Whonix
            # gateway, not held, no template the hub manages), as a project's
            # network is; a read that fails refuses.
            try:
                fleet._usable_gateway(app, egress)
            except fleet.ProjectError as e:
                raise OpFilesError(str(e)) from None
            except Exception as e:
                raise OpFilesError(f"whether '{egress}' is a usable gateway cannot be read "
                                   f"({type(e).__name__}); try again") from None
        if pool is not None:
            try:
                used = budget.persistent_sum(app)
            except Exception:
                raise OpFilesError("the disk AI space uses cannot be read, so a new pool cap "
                                   "cannot be checked against it") from None
            if pool < used:
                raise OpFilesError(f"a pool cap of {pool} bytes is below the {used} AI space "
                                   f"already uses")
        name = None
        try:
            if pool is not None:
                name = "pool-cap"
                _write(paths["pool-cap"], f"{pool}\n")
                out.append(f"pool-cap: {pool}")
            if private is not None:
                name = "private-cap"
                _write(paths["private-cap"], f"{private}\n")
                out.append(f"private-cap: {private}")
            name = "birth-egress"
            if egress == "none":
                _remove(paths["birth-egress"])
                out.append("birth-egress: not set")
            elif egress is not None:
                _write(paths["birth-egress"], f"{egress}\n")
                out.append(f"birth-egress: {egress}")
            if keep is not None:
                name = "audit-keep-days"
                _write(paths["audit-keep-days"], f"{keep}\n")
                out.append(f"audit-keep-days: {keep}" + (
                    " (rotated audit logs are never removed)" if keep == "off" else
                    " (the hourly timer removes a rotated audit log once it is older)"))
        except Exception as e:
            # Each file is written whole or not at all; say which were.
            raise OpFilesError(f"{name} could not be written ({type(e).__name__})", out) from None
    return out


# ---------------------------------------------------------------------- setup

def setup(app, pool_cap, private_cap) -> list:
    """The one-time setup of a fresh qmcp-mgmt: an empty project record (kept
    when one exists), the pool cap, the private-volume cap, and last the hub
    file, naming this instance's hub (`mcp-control`, `mcp-control-N`), the
    name the policy file gives it. Until the hub file names it the services
    refuse the hub, so it is answered only once the rest is in place.
    Refused once the hub file names this instance's hub: the caps change with
    `settings set`. A hub file that is missing, malformed or names another
    qube is written again (it grants nothing), so a run that failed part-way,
    or a file copied from another instance, is put right by running it."""
    from qmcp import fleet, names
    pool = _size(fleet, pool_cap)
    private = _size(fleet, private_cap)
    if private > pool:
        raise OpFilesError(f"the private-volume cap ({private} bytes) is larger than the pool "
                           f"cap ({pool} bytes)")
    paths = _paths()
    out = []
    with _locks():
        if core.read_hub() is not None:
            raise OpFilesError(f"qmcp-mgmt is set up already (the hub file names "
                               f"{names.HUB}); change the caps with qmcp settings set")
        # A migration brings AI space with it: a cap below what it holds now
        # would refuse every create from the start.
        try:
            used = budget.persistent_sum(app)
        except Exception:
            raise OpFilesError("the disk AI space uses cannot be read, so the pool cap cannot "
                               "be checked against it; try again") from None
        if pool < used:
            raise OpFilesError(f"a pool cap of {pool} bytes is below the {used} AI space "
                               f"already uses")
        name = None
        try:
            if not os.path.lexists(projects.PROJECTS_PATH):
                name = "projects.json"
                projects.save({})
                out.append("projects.json: no projects yet")
            name = "pool-cap"
            _write(paths["pool-cap"], f"{pool}\n")
            out.append(f"pool-cap: {pool}")
            name = "private-cap"
            _write(paths["private-cap"], f"{private}\n")
            out.append(f"private-cap: {private}")
            name = "hub"
            _write(core.HUB_PATH, f"{names.HUB}\n")
            out.append(f"hub: {names.HUB}")
        except Exception as e:
            raise OpFilesError(f"{name} could not be written ({type(e).__name__}); run qmcp "
                               f"setup again to finish", out) from None
    out.append("set up: the services answer the hub from now on; qmcp check says what is "
               "left to do")
    return out


def _size(fleet, text) -> int:
    try:
        return fleet.parse_size(text)
    except fleet.ProjectError as e:
        raise OpFilesError(str(e)) from None
