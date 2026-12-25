"""qmcp.birth — names, badges and network for every qube qmcp creates.

**The reserved name namespace.** The hub proposes names only inside a
prefix reserved for AI (`/etc/qmcp/name-prefix`, default `ai-`), and a name
outside it is refused on its shape alone, before any lookup. A collapsed
"already exists" message would not be enough: a create has three outcomes —
free, taken inside AI space, taken outside it — and the hub can list the
second, so a uniform refusal still reveals the third by subtraction, and
timing separates them anyway. The only fix is to make the third impossible.
Residual, stated: a qube outside AI space whose name sits inside the
caller's space stays detectable by one real create (accepted; the operator
who wants such a qube unseen gives it a name outside the space).

**Strip on create.** `admin.vm.CreateDisposable` gives the new qube its
disposable template's tags, so a created
qube must not be assumed clean. `stamp()` adds what the child must carry —
the umbrella and, for a workload, its slot badge (a
spawn's is its creator's, a clone's its source's) — carries the platform's
Whonix marker forward, removes every other tag in our controlled vocabulary
(`qmcp-guarded` included: a child spawned from a guarded template is managed;
every role and slot badge, so a clone of a lead is no lead), and then
reads the tags back and asserts the exact result, both ways. The caller rolls
the qube back if it raises. Tags outside our vocabulary (the operator's own,
`created-by-*`) are left alone.

**A copy is built in its own order** (`create_copy`, then `fill_copy`):
a clone, a standalone made from a template, and a lead cloned from one of the
hub's qubes. qubesadmin's `clone_vm`, which `qvm-clone` and `qvm-create
--standalone -t T` run, creates the qube, copies its source's properties, then
its tags one by one in the sorted order qubesd lists them (source-read), so
`ai-managed` lands before badges that sort after it, then features and
volumes, which took seconds for a standalone (5.6 s measured on Qubes 4.3.1).
A copy would thus be in AI space before it is complete, for those seconds.
So qmcp-mgmt creates the qube with none of the source's tags, copies
properties, features, notes and the volumes into it (none of the operator's
tags), and
only then labels and stamps it: the stamp is the first moment the qube is in
AI space, and its restricting badges go on first. A standalone made from a template takes the template's features,
as `qvm-create --standalone` does, the template's own values of the
properties an AppVM follows from its template (`TEMPLATE_PROPS`), and a copy
of its root, in the template root's pool; its private volume is new. It takes
none of the template's tags, firewall rules or device assignments: its stamp
then carries `anon-vm` from the template (an AppVM on a Whonix template also
gets what Whonix's addon puts on it; a standalone does not). A clone takes what
`clone_vm` copies, keeping each volume's pool, but device assignments, menu
entries and a disposable template's `preload-dispvm*`.

**Birth network** (the hub's creates; a lead's follow its project's list).
A hub request for no network is always granted (`services._birth_netvm`).
Otherwise first match wins; every answer but "no network" is an enrolled
gateway (`qmcp.gateways`) or a proxy of the slot the new qube joins
(`services._proxy_netvm`), and a network, or whether it is enrolled, that
cannot be read refuses the create:
  1. the creation source's netvm, when the source answers for itself — a
     clone source or a disposable template, including "no network"; a
     source on a network that is not enrolled refuses the create;
  2. `/etc/qmcp/birth-egress`, operator-owned, if it is enrolled;
  3. refuse the create.
A TemplateVM used as the base of a spawn does not answer for itself: its
netvm is an update path, not a workload's network.

qubesd's tag validator accepts only letters, digits, `-` and `_` (measured
2026-08-18), which is why the separator is `_`.
"""
from __future__ import annotations

import re

from qmcp import core, firewall, gateways, names, projects
from qmcp.core import AI_MARKER, BIRTH_TAG, GUARDED, HELD_MARKER, UMBRELLA, USE_TAG, ref_name

SEP = "_"
NAMESPACE = names.NS
#: 1.x's provenance badge, `qmcp-owner_<caller>`.
OWNER_PREFIX = f"{NAMESPACE}owner{SEP}"
#: 1.x's egress lock. Nothing reads it since no network moves.
EGRESS_LOCK_PREFIX = f"{NAMESPACE}egress-locked{SEP}"
#: 1.x's suffixed badges, which a migrated qube may still wear: they grant
#: nothing in 2.0, and qmcp-mgmt's `tag.Remove` names its tags exactly, so the
#: operator takes them off (migrate step 3; `qmcp check` names them). Never
#: added, never removed, never counted against a stamp.
LEFTOVER_PREFIXES = (OWNER_PREFIX, f"{NAMESPACE}tombstone{SEP}", EGRESS_LOCK_PREFIX)

#: The pre-1.0 tier tags. No longer meaningful, but a child must never carry
#: one, so they stay in the controlled vocabulary.
LEGACY_TIER_TAGS = frozenset({"ai-exec", "ai-net", "ai-full"})
#: 1.x's fixed-name badges, shared by every instance (never renamed): 2.0
#: only takes them off.
LEGACY_FIXED_TAGS = frozenset({"qmcp-stopped", "qmcp-hubblind", "qmcp-anon", "qmcp-open",
                               "qmcp-open-fw"})

#: Restrictions a child inherits unconditionally. `anon-vm` is the platform's
#: Whonix marker: losing it on a clone would be a deanonymisation event.
RESTRICTION_TAGS = frozenset({"anon-vm"})

NAME_PREFIX_PATH = "/etc/qmcp/name-prefix"
DEFAULT_NAME_PREFIX = names.DEFAULT_NAME_PREFIX
_PREFIX_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9-]{0,15}\Z")
#: A name qmcp may create: letters, digits and dashes, starting with a letter
#: or digit. Narrower than Qubes allows on purpose (no dots or underscores).
NAME_RE = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9-]{0,30}\Z")

BIRTH_EGRESS_PATH = "/etc/qmcp/birth-egress"


# ----------------------------------------------------------------- names

def read_name_prefix(path: str | None = None) -> str:
    """The reserved prefix. Malformed or absent falls back to the DEFAULT —
    the restrictive answer here, since "no prefix" would reopen the oracle."""
    try:
        with open(NAME_PREFIX_PATH if path is None else path, encoding="utf-8") as fh:
            word = fh.read(256).split("#", 1)[0].strip()
    except (OSError, UnicodeDecodeError):
        return DEFAULT_NAME_PREFIX
    return word if _PREFIX_RE.match(word) else DEFAULT_NAME_PREFIX


def name_refusal(name, prefix: str) -> str | None:
    """None if `name` may be created, else why not. Depends on `name` and
    `prefix` only, never on the host, so it is constant time and no oracle.
    Callers run it before any lookup."""
    if not isinstance(name, str) or not NAME_RE.match(name):
        return "name must be letters, digits and dashes, 1-31 chars, starting with a letter or digit"
    if not name.startswith(prefix):
        return f"name must start with '{prefix}': that namespace is reserved for AI-created qubes"
    if len(name) <= len(prefix):
        return f"name must have something after the reserved '{prefix}' prefix"
    return None


# ----------------------------------------------------------------- badges

class TagIO:
    """read/add/remove for one qube's tags, supplied by the caller.

    Spawn and Clone hold a VM object. SpawnDisposable must talk to qubesd
    directly, because qubesadmin's domain cache lags CreateDisposable by
    seconds and `app.domains[name]` raises meanwhile.
    """

    __slots__ = ("read", "add", "remove")

    def __init__(self, read, add, remove) -> None:
        self.read, self.add, self.remove = read, add, remove

    @classmethod
    def for_vm(cls, vm):
        return cls(lambda: set(vm.tags), vm.tags.add, vm.tags.discard)

    @classmethod
    def for_qubesd(cls, app, name):
        def _read():
            raw = app.qubesd_call(name, "admin.vm.tag.List")
            return set(raw.decode(errors="replace").split())
        return cls(_read,
                   lambda t: app.qubesd_call(name, "admin.vm.tag.Set", t),
                   lambda t: app.qubesd_call(name, "admin.vm.tag.Remove", t))


#: The restore check's hold and the block, by the names the tests use.
HELD = core.QUARANTINE
BLOCKED = projects.BLOCKED


def controlled(tag: str) -> bool:
    """A tag in qmcp's vocabulary. `qmcp-use` is not: the operator puts it
    on a qube of theirs to let qmcp-mgmt read it, and only the operator takes
    it off (the policy allows qmcp-mgmt no write of it)."""
    if tag == USE_TAG:
        return False
    return tag in LEGACY_TIER_TAGS or tag in LEGACY_FIXED_TAGS or names.in_namespace(tag) \
        or tag in (UMBRELLA, GUARDED)


def leftover(tag: str) -> bool:
    """One of 1.x's suffixed badges (`LEFTOVER_PREFIXES`)."""
    return tag.startswith(LEFTOVER_PREFIXES)


def removable(tag: str) -> bool:
    """A tag in qmcp's vocabulary that qmcp-mgmt takes off: not a 1.x leftover."""
    return controlled(tag) and not leftover(tag)


def is_restriction(tag: str) -> bool:
    return tag in RESTRICTION_TAGS


#: Tags Qubes itself keeps on every qube, from its creator or from its own
#: properties: a fresh qube already has its own, so these are never copied.
QUBES_TAG_PREFIXES = ("created-by-", "audiovm-", "guivm-", "relayvm-")

#: The properties an AppVM follows from its template while it has none of its
#: own (Qubes' `_default_with_template`, and `virt_mode` and `kernelopts`,
#: whose defaults read the template too), but `bootmode`, which an AppVM takes
#: from the template's `appvm_default_bootmode`. A standalone made from a template
#: takes the template's own values of these, so it boots as an AppVM of it would.
TEMPLATE_PROPS = ("kernel", "kernelopts", "virt_mode", "memory", "maxmem", "vcpus",
                  "default_user", "qrexec_timeout", "shutdown_timeout", "management_dispvm")
#: The properties 30-qmcp.policy lets qmcp-mgmt set, exactly: a copy sets
#: none other (tests/test_copy_v2.py holds the two in step).
COPY_PROPS = frozenset({
    "label", "memory", "maxmem", "vcpus", "netvm", "template", "default_dispvm",
    "template_for_dispvms", "provides_network", "autostart", "include_in_backups",
    "default_user", "qrexec_timeout", "shutdown_timeout", "debug", "keyboard_layout",
    "stubdom_mem", "auto_cleanup"})
#: What the create itself sets: never copied.
SET_AT_CREATE = frozenset({"label", "template"})
#: What goes on only once the stamp has put `ai-managed` on (the birth
#: order): a disposable template that is not yet in AI space is one A1's
#: `@dispvm:@tag:ai-managed` deny does not cover (`after_stamp`).
AFTER_STAMP = frozenset({"template_for_dispvms"})
#: What a 1.x copy carried and a 2.0 copy leaves at its default: another
#: qube's service (guivm, audiovm, management_dispvm), weaker isolation
#: (virt_mode), the kernel and its command line, the addresses. A copy
#: reports the ones its source does not leave at their default.
LEFT_AT_DEFAULT = ("kernel", "kernelopts", "virt_mode", "guivm", "audiovm",
                   "management_dispvm", "bootmode", "appvm_default_bootmode",
                   "mac", "ip", "ip6")
#: Qubes' own tag a stock clone keeps, which a copy puts back on a TemplateVM
#: only: its updates go through Whonix's gateway (`anon-vm` comes back with
#: the stamp, `RESTRICTION_TAGS`).
TEMPLATE_ONLY_TAGS = ("whonix-updatevm",)
#: What the reply says in place of the operator's tags, whose names the hub
#: may not read.
OPERATORS_TAGS = "the operator's tags"
#: The volumes a copy can take: those its source keeps across a restart.
VOLUMES = ("root", "private")


#: 2.0's markers outside the `qmcp-` namespace, which the install's policy
#: and qubesd put on (`tag-created-vm-with`): never the operator's.
MARKER_TAGS = frozenset({AI_MARKER, HELD_MARKER, "mcp-mgmt"})


def operators(tag: str) -> bool:
    """A tag that is the operator's own: not ours, no restriction, no marker,
    and none that Qubes keeps itself. `qmcp-use` is the operator's, but on
    the qube they gave for use: a copy never takes it (qmcp-mgmt may not write
    it)."""
    return not controlled(tag) and not is_restriction(tag) and tag not in MARKER_TAGS \
        and tag != USE_TAG and not tag.startswith(QUBES_TAG_PREFIXES) and not names.foreign(tag)


def copied_volumes(source, standalone: bool) -> tuple:
    """The volumes a copy takes from `source`: a standalone made from a template
    its root alone (its private volume is new); a clone every volume its source
    keeps across a restart (`save_on_stop`), as `clone_vm` copies them: a
    template's or a standalone's root and private, an AppVM's private, nothing
    of a disposable's. Raises when a volume cannot be read."""
    if standalone:
        return ("root",)
    return tuple(v for v in VOLUMES if v in source.volumes and source.volumes[v].save_on_stop)


def create_copy(app, source, name: str, klass: str, label: str, standalone: bool = False):
    """Create the qube a copy fills, with none of its source's tags: `klass`, on
    the source's template for an AppVM or a DispVM, each copied volume in the pool its
    source's is in (as `clone_vm` keeps it). The caller fills it
    (`fill_copy`), then labels and stamps it, and rolls it back on any failure
    after this returns."""
    template = core.template_of(source) if klass in ("AppVM", "DispVM") else None
    pools = {v: str(source.volumes[v].pool) for v in copied_volumes(source, standalone)}
    return app.add_new_vm(klass, name, label, template=template, pools=pools or None)


def make_dvmt(vm) -> None:
    """Make the stamped qube a disposable template, read back. Only once it
    wears `ai-managed` (`AFTER_STAMP`); raises, so the caller rolls back."""
    vm.template_for_dispvms = True
    if not core.is_dvmt(vm):
        raise RuntimeError("template_for_dispvms did not read back")


#: `fill_copy` names a local list `names`; the module's check, by another name.
_foreign_feature = names.foreign_feature
_leftover_feature = names.leftover_feature


def fill_copy(app, vm, source, standalone: bool) -> list:
    """Copy `source` into the qube `create_copy` made, before it is in AI space,
    setting only `COPY_PROPS`. A standalone made from a template
    (`standalone`) takes the template's own values of those of
    `TEMPLATE_PROPS`, its features and its root. A clone takes every listed
    property the source does not leave at its default, its features, its
    firewall rules, its notes, and every volume the source keeps
    (`copied_volumes`). Both keep the source's denied devices, through Qubes'
    add-only call, read back. The operator's tags are never copied;
    `whonix-updatevm` goes back onto a TemplateVM. The `qmcp-id` label is
    never copied: the caller writes the qube's own. Returns what a 1.x copy
    carried and this one left out (the property names, and `OPERATORS_TAGS`),
    for the reply. Raises on any failure, so the caller rolls the qube back."""
    have = set(source.property_list())
    if standalone:
        names = [p for p in TEMPLATE_PROPS if p in COPY_PROPS]
    else:
        names = sorted(COPY_PROPS - SET_AT_CREATE - AFTER_STAMP)
    left = [p for p in LEFT_AT_DEFAULT
            if p in have and (not standalone or p in TEMPLATE_PROPS)
            and not source.property_is_default(p)]
    for prop in names:
        if prop not in have or source.property_is_default(prop):
            continue
        value = getattr(source, prop)
        try:
            setattr(vm, prop, value)
        except AttributeError:
            # A property the new qube's class lacks, or a write qubesd answered
            # with no reply (QubesPropertyAccessError is an AttributeError):
            # `clone_vm` skips both the same way. The read above is strict.
            continue
    for key, value in source.features.items():
        # `preload-dispvm*` is a disposable template's queue of its own
        # disposables, and its maximum would start preloading from the copy
        # while it is half-built and outside AI space; the operator sets it.
        if key == core.ID_FEATURE \
                or _foreign_feature(key) \
                or _leftover_feature(key) \
                or key.startswith("preload-dispvm") \
                or key == "tag-created-vm-with":
            # tag-created-vm-with is refused by the policy: it would put its
            # tags on whatever the copy creates.
            continue
        vm.features[key] = value
    _copy_denied(app, vm, source)
    if not standalone:
        tags = core.tags_of(source)
        if any(operators(t) and t not in TEMPLATE_ONLY_TAGS for t in tags):
            left.append(OPERATORS_TAGS)
        if core.klass_of(vm) == "TemplateVM":
            for tag in TEMPLATE_ONLY_TAGS:
                if tag in tags:
                    vm.tags.add(tag)
        firewall.restore_rules(app, vm.name, firewall.read_rules(app, source.name))
        notes = source.get_notes()
        if notes:
            vm.set_notes(notes)
    for name in copied_volumes(source, standalone):
        vm.volumes[name].clone(source.volumes[name])
    return left


def _denied(app, name) -> list:
    """A qube's denied device interfaces, read as Qubes' own `qvm-device`
    reads them: the property `devices_denied`, 7 characters an interface
    (qubesadmin's `DeviceInterface.from_str_bulk`)."""
    raw = app.qubesd_call(name, "admin.vm.property.Get", "devices_denied").decode("ascii")
    parts = raw.split(" ", 2)
    text = parts[2].strip() if len(parts) == 3 else ""
    if len(text) % 7:
        raise RuntimeError(f"the denied devices of {name} do not read as interfaces")
    return [text[i:i + 7] for i in range(0, len(text), 7)]


def _copy_denied(app, vm, source) -> None:
    """The source's denied devices onto the copy, through Qubes' add-only
    call (never the property, which could empty a list), read back."""
    want = _denied(app, source.name)
    if not want:
        return
    app.qubesd_call(vm.name, "admin.vm.device.denied.Add", None, "".join(want).encode("ascii"))
    missing = set(want) - set(_denied(app, vm.name))
    if missing:
        raise RuntimeError("the copy's denied devices did not read back")

def expected_tags(source_tags, slot_badge: str | None = None,
                  extra=()) -> set:
    want = {UMBRELLA} | set(extra)
    if slot_badge is not None:
        want.add(slot_badge)
    want |= {t for t in set(source_tags) if is_restriction(t)}
    return want


def _remove_order(tag: str) -> tuple:
    """Badges that route a caller in (a lead's, a slot's) come off
    first and `qmcp-guarded` last, so a failure between two removals leaves
    the child guarded with less, never unguarded with a routed badge."""
    return (tag == GUARDED, tag)


def stamp(io: TagIO, source_tags, slot_badge: str | None = None,
          extra=(), finish: bool = True) -> set:
    """Make the child's controlled tags exactly `expected_tags`, or raise.
    `extra`: more badges the child wears (a project proxy's `qmcp-proxy`).

    Add before remove: a failure in between leaves an over-badged qube that
    the caller's rollback can still find, never an umbrella-less one it
    cannot. The block goes on first, then `ai-managed` before any slot badge
    (the badge order).
    """
    want = expected_tags(source_tags, slot_badge, extra)
    have = set(io.read())
    # A child already held for the operator's review (a disposable the gate
    # held before it was claimed) is never released by a create: only the
    # operator lifts a hold. Refused, so the caller rolls the child back.
    if HELD in have:
        raise RuntimeError("the new qube is held for the operator's review")
    # Nor is a badge that keeps someone out (the block) ever taken off a
    # child that arrived wearing it unasked: the platform copied it from a
    # template that was blocked after the caller's checks, and stripping it
    # would hand the caller an unblocked child built on that template.
    # Refused: the caller rolls back.
    arrived = (have & {BLOCKED}) - want
    if arrived:
        raise RuntimeError(f"the new qube arrived wearing {sorted(arrived)}")
    # Nor a child that arrived in another qmcp instance's sight (a disposable
    # takes its template's tags in one call): its badges are not this
    # instance's to strip, and the shared hold marker it came with is
    # another instance's hold, never this create's. Refused: rolled back.
    if names.foreign_scope(have):
        raise RuntimeError("the new qube arrived wearing another qmcp instance's badges or "
                           "its hold")
    # The marker every instance shares goes on with `ai-managed` and never
    # comes off: qubesd puts it on every qube qmcp-mgmt creates (its feature
    # `tag-created-vm-with`, which qmcp-mgmt cannot read). A child without it
    # is refused before `ai-managed` goes on, and the caller rolls it back.
    if AI_MARKER not in have:
        raise RuntimeError(f"the new qube arrived without {AI_MARKER}: qmcp-mgmt's "
                           f"tag-created-vm-with does not name it")
    # The birth order: the shared marker, then the
    # block, before anything else, so a qmcp-mgmt that dies part-way leaves a
    # child nothing reaches; the block comes off last, and `qmcp-birth` after
    # it. Neither is in `want`, so both stay out of the checks below.
    block = (HELD_MARKER, BLOCKED)
    ours = [t for t in block if t not in have]
    for tag in ours:
        io.add(tag)
    for tag in sorted(want - have, key=lambda t: (t != UMBRELLA, t)):
        io.add(tag)
    for tag in sorted((t for t in have - want if removable(t) and not is_restriction(t)
                       and t not in block and t != BIRTH_TAG), key=_remove_order):
        io.remove(tag)
    final = set(io.read())
    missing = (want | {AI_MARKER}) - final
    if missing:
        raise RuntimeError(f"birth stamp incomplete: missing {sorted(missing)}")
    extra = {t for t in final - want if removable(t) and t not in block and t != BIRTH_TAG}
    if extra:
        raise RuntimeError(f"birth stamp carries unexpected tags: {sorted(extra)}")
    # Then the block off and `qmcp-birth` (`done`), unless the caller has
    # steps of its own after the stamp (a lead's badges, a flag), which take
    # it off themselves as their last step.
    if finish:
        done(io)
    return want


def done(io: TagIO) -> None:
    """A create's last step: the block off (the block before its marker),
    then `qmcp-birth`, read back. A marker the child arrived with comes off
    too: the stamp put a block of its own before it."""
    have = set(io.read())
    for tag in (BLOCKED, HELD_MARKER, BIRTH_TAG):
        if tag in have:
            io.remove(tag)
    left = set(io.read()) & {BLOCKED, HELD_MARKER, BIRTH_TAG}
    if left:
        raise RuntimeError(f"birth stamp: {sorted(left)} did not come off")


# ----------------------------------------------------------------- network

def resolve_egress(app, source_vm, source_authoritative: bool, path: str | None = None):
    """(netvm name or None, rule). Branch on the RULE: `unresolved` means
    refuse; `source-offline` is a resolved answer of "no network". Every
    network answer is an enrolled gateway that still qualifies
    (`gateways.usable`: a read that fails is not usable). The caller's own
    network is never read: the hub is outside qmcp-mgmt's scope, so a create
    from a TemplateVM gets the configured birth egress or nothing."""

    if source_authoritative:
        # A clone source or a disposable template answers for itself, "none"
        # included; a network that is not enrolled is refused rather than
        # re-homed. A TemplateVM base never gets here: its netvm is an update
        # path, so a template's netvm must not decide a child's network.
        try:
            src = ref_name(source_vm.netvm)
        except Exception:
            return None, "unresolved"
        if src is None:
            return None, "source-offline"
        return (src, "source") if gateways.usable(app, src) else (None, "unresolved")

    try:
        configured = read_birth_egress(path)
    except OSError:
        return None, "unresolved"        # a file that does not read is no "not set"
    if not configured:
        return None, "unset"             # refused too, and the reply says why
    if gateways.usable(app, configured):
        return configured, "configured"
    return None, "unresolved"


def read_birth_egress(path: str | None = None) -> str:
    """The configured birth egress, or "" when none is set (no file). A file
    that exists and does not read raises: a create then refuses, never takes
    it for "not set"."""
    try:
        with open(BIRTH_EGRESS_PATH if path is None else path, encoding="utf-8") as fh:
            return fh.read(256).split("#", 1)[0].strip()
    except FileNotFoundError:
        return ""
    except UnicodeDecodeError:
        raise OSError(f"{BIRTH_EGRESS_PATH if path is None else path} is not UTF-8") from None
