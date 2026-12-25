"""A fake qubesadmin for the library's (dom0/qmcp) offline suite.

It models the platform behaviour the library's security depends on, not just
return values: in 0.9.x a mock whose clone returned a clean qube kept a
self-escalation bug green through a whole stage. So:

- `clone_vm` copies the source's tags (all but `created-by-*`), properties,
  label, features, firewall, device assignments (unless `ignore_devices`) and
  volume sizes. With `new_cls="StandaloneVM"` and `ignore_volumes=("private",)`
  it is qubesadmin's template-based standalone (what `qvm-create --standalone
  -t T` runs): the new qube gets the source's root and a fresh default private.
  A root is copied as it was when its qube last stopped: a running qube's
  changes since it started are not in it (both measured 2026-10-10 on Qubes
  4.3.1);
- `admin.vm.CreateDisposable` copies the disposable template's tags and
  network, and the new qube stays invisible to `app.domains` until
  `clear_cache()` (qubesadmin's cache lags CreateDisposable by seconds);
- `add_new_vm` puts the new qube on the system default netvm and default
  disposable template, as qvm-create does;
- tag names are validated as qubesd validates them (no `:` or `.`);
- removing a running qube fails, as qubesd refuses it;
- features answer `check_with_template` through the template chain, as
  qubesadmin does (a template's `qubes-firewall` reaches the qubes built on it);
  a feature read (`features[key]`, `.get`, `in`) is `admin.vm.feature.Get` and
  can fail (`feature.get`, or `feature.get:<qube>`), as in qubesadmin, where only
  a missing feature is a KeyError;
- every qube has a `uuid`, read like any property, which qubesd never lets a
  client set; a clone gets a NEW one and keeps the source's features, as a
  `qvm-clone` and a backup restore do (measured 2026-10-10 on Qubes 4.3.1);
- a qube's firewall is a list of rule lines behind `admin.vm.firewall.Get` and
  `Set`; a new qube's is `action=accept`, and qubesd's own spelling is modelled
  where qmcp reads it back (`dstports=443` reads back as `dstports=443-443`);
- `vm.tags` is no set: iterating it is `admin.vm.tag.List` and `in` is
  `admin.vm.tag.Get`, each a read that can fail, as in qubesadmin;
- the network and disposable properties follow Qubes 4.3's classes: dom0 and
  a RemoteVM have no network properties, a RemoteVM no `default_dispvm`, and
  only an AppVM or a StandaloneVM has `template_for_dispvms` (measured on
  Qubes 4.3 for dom0, a TemplateVM and an AppVM; the rest read from Qubes'
  source). A missing one raises AttributeError, as qubesadmin's
  QubesNoSuchPropertyError does. `template` is there only for an AppVM and a
  DispVM; the other properties modelled here are not trimmed per class;
- a removed qube's tag read and tag add, its feature reads and writes and its
  `property_list()` raise a KeyError, as qubesadmin's QubesVMNotFoundError
  does, so its `features.get` answers the default and its `tags.discard`
  nothing; its property reads fail with the property-access error, and its
  power state reads `NA`, as qubesadmin's do (all measured on Qubes 4.3.2); its
  class, which qubesadmin caches from the domain list, still reads;

Failures are injected by name through `app.fail`, every read under that key,
or `app.fail_reads(key, "ok fail")`, some reads in order. A tag read's keys are
`tag.List`, `tag.Get` and either with `:<qube>`; `lookup:<qube>` fails `name in
app.domains`. Each injected exception's
message carries SECRET, so a test can assert no raw exception text ever reaches
a reply.
"""
from __future__ import annotations

import collections
import re
import uuid as _uuid

GiB = 1024 ** 3
SECRET = "SECRET-qubes_dom0/vm-pool-private-lvm"

_TAG_RE = re.compile(r"\A[A-Za-z0-9_-]+\Z")
#: A name qubesd accepts for a new qube (its validate_name): a letter first.
_NAME_RE = re.compile(r"\A[a-zA-Z][a-zA-Z0-9_.-]{0,30}\Z")
# Properties each class has, as `property_list()` reports them.
_BASE_PROPS = ["label", "netvm", "provides_network", "default_dispvm", "memory",
               "maxmem", "vcpus", "kernel", "autostart", "template_for_dispvms",
               "name", "virt_mode", "management_dispvm", "guivm", "audiovm"]
#: What a class lacks in Qubes 4.3: dom0 has no network, and only an AppVM or a
#: StandaloneVM can be a disposable template. (`template` is added only for the
#: classes that have one.)
_CLASS_LACKS = {
    "AdminVM": {"netvm", "provides_network", "template_for_dispvms", "visible_gateway", "dns"},
    "RemoteVM": {"netvm", "provides_network", "template_for_dispvms", "default_dispvm",
                 "visible_gateway", "dns"},
    "TemplateVM": {"template_for_dispvms"},
    "DispVM": {"template_for_dispvms"},
}



_STARTS = [0]


def _start_stamp() -> str:
    """A distinct start_time per start, as qubesd's is."""
    _STARTS[0] += 1
    return f"1790000000.{_STARTS[0]:06d}"

class Injected(Exception):
    pass


class InjectedNotFound(Injected, KeyError):
    """A read of a qube qubesd no longer has, as qubesadmin raises it: its
    QubesVMNotFoundError is a KeyError."""


class InjectedPropertyAccess(Injected, AttributeError):
    """A property read that fails, as qubesadmin raises it: its
    QubesPropertyAccessError is an AttributeError too, so `getattr` with a
    default swallows it."""


class FakeLabel:
    def __init__(self, name):
        self.name = name


class FakeVolume:
    def __init__(self, vm, name, size, save_on_stop=True, pool="vm-pool"):
        self._vm, self._name, self.size = vm, name, size
        self.save_on_stop, self.pool = save_on_stop, pool

    def resize(self, size):
        self._vm.app._admin("admin.vm.volume.Resize", self._name, self._vm.__dict__["name"])
        self._vm.app._maybe_fail("resize")
        if size > self.size:
            self.size = size

    def clone(self, source):
        """admin.vm.volume.CloneFrom/CloneTo: this volume becomes a copy of
        `source`, at its size. A root holds what its qube had when it last
        stopped."""
        self._vm.app._admin("admin.vm.volume.CloneFrom", source._name, source._vm.__dict__["name"])
        self._vm.app._admin("admin.vm.volume.CloneTo", self._name, self._vm.__dict__["name"])
        self._vm.app._maybe_fail("volume.clone")
        self.size = source.size
        if self._name == "root":
            self._vm.__dict__["_root"] = source._vm.committed_files()


class FakeTags:
    """vm.tags as qubesadmin has it: iterating is `admin.vm.tag.List` and `in`
    is `admin.vm.tag.Get`, each a qubesd call that can fail. Not a set subclass,
    so `set(vm.tags)` iterates, as it must against qubesd (CPython copies a set
    subclass without calling its `__iter__`)."""

    def __init__(self, vm, tags=()):
        self._vm, self._tags = vm, set(tags)

    def _read(self, method, arg=None):
        app, name = self._vm.app, self._vm.__dict__["name"]
        app._admin(f"admin.vm.{method}", arg, name)
        if app.domains._any(name) is not self._vm:
            raise InjectedNotFound(f"QubesVMNotFoundError {name}")
        app._maybe_fail(method)
        app._maybe_fail(f"{method}:{name}")

    def raw(self) -> set:
        """The tags as they are, for the fake itself and a test's assertions:
        no qubesd read, so nothing injected fails it."""
        return set(self._tags)

    def __iter__(self):
        self._read("tag.List")
        return iter(sorted(self._tags))

    def __contains__(self, tag):
        self._read("tag.Get", tag)
        return tag in self._tags

    def add(self, tag):
        # A removed qube's add raises, its discard answers nothing (measured
        # on Qubes 4.3.2: qubesadmin's discard swallows the KeyError).
        app, name = self._vm.app, self._vm.__dict__["name"]
        app._admin("admin.vm.tag.Set", tag, name)
        if app.domains._any(name) is not self._vm:
            raise InjectedNotFound(f"QubesVMNotFoundError {name}")
        self._vm.app._maybe_fail(f"tag.add:{tag}")
        self._vm.app._maybe_fail("tag.add")
        if not _TAG_RE.match(tag):
            raise ValueError("disallowed characters")
        self._tags.add(tag)
        self._vm.app.tag_log.append((self._vm.__dict__["name"], frozenset(self._tags)))
        # qubesd sets the tag, then saves and fires its event: either can
        # fail after the tag is set, so a write can land and still raise.
        self._vm.app._maybe_fail(f"tag.add.landed:{tag}")

    def discard(self, tag):
        self._vm.app._admin("admin.vm.tag.Remove", tag, self._vm.__dict__["name"])
        self._vm.app._maybe_fail(f"tag.discard:{tag}")
        self._tags.discard(tag)

    def update(self, tags):
        for tag in tags:
            self.add(tag)

    def clear(self):
        self._tags.clear()


class FakeFeatures(dict):
    def __init__(self, vm, items=None):
        super().__init__(items or {})
        self._vm = vm

    def _gone(self):
        # A stale handle to a removed qube: qubesadmin raises its
        # QubesVMNotFoundError, a KeyError, so `.get` answers its default
        # (measured on Qubes 4.3.2).
        app, name = self._vm.app, self._vm.__dict__["name"]
        if app.domains._any(name) is not self._vm:
            raise InjectedNotFound(f"QubesVMNotFoundError {name}")

    def _read(self, method="admin.vm.feature.Get", key=None):
        self._vm.app._admin(method, key, self._vm.__dict__["name"])
        self._gone()
        app = self._vm.app
        app._maybe_fail("feature.get")
        app._maybe_fail(f"feature.get:{self._vm.__dict__['name']}")

    def __getitem__(self, key):
        self._read(key=key)
        return dict.__getitem__(self, key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key):
        self._read(key=key)
        return dict.__contains__(self, key)

    def items(self):
        """admin.vm.feature.List, then a Get for each: a read that can fail."""
        self._read("admin.vm.feature.List")
        for key in dict.keys(self):
            self._vm.app._admin("admin.vm.feature.Get", key, self._vm.__dict__["name"])
        return list(dict.items(self))

    def __setitem__(self, key, value):
        self._vm.app._admin("admin.vm.feature.Set", key, self._vm.__dict__["name"])
        self._gone()
        self._vm.app._maybe_fail("feature.set")
        self._vm.app._maybe_fail(f"feature.set:{key}")
        super().__setitem__(key, value)
        # qubesd applied it, and the reply was lost.
        self._vm.app._maybe_fail("feature.set.landed")

    def __delitem__(self, key):
        self._vm.app._admin("admin.vm.feature.Remove", key, self._vm.__dict__["name"])
        self._gone()
        self._vm.app._maybe_fail("feature.remove")
        self._vm.app._maybe_fail(f"feature.remove:{key}")
        super().__delitem__(key)

    def check_with_template(self, key, default=None):
        self._vm.app._admin("admin.vm.feature.CheckWithTemplate", key, self._vm.__dict__["name"])
        self._vm.app._maybe_fail("feature.check")
        vm = self._vm
        gate, self._vm.app.__dict__["policy_gate"] = self._vm.app.__dict__.get("policy_gate"), None
        try:
            return self._chain(vm, key, default)
        finally:
            self._vm.app.__dict__["policy_gate"] = gate

    @staticmethod
    def _chain(vm, key, default):
        """qubesd walks the chain itself: no call of the caller's per step."""
        for _ in range(8):
            if key in vm.features:
                return dict.__getitem__(vm.features, key)
            vm = vm._props.get("template")
            if vm is None:
                break
        return default


#: qubesd's own order for a rule's options, as Qubes 4.3.1 states them back
#: (measured 2026-10-04): the action, the destination, proto, ports, ICMP type.
_QUBESD_ORDER = ("action", "dsthost", "dst4", "dst6", "proto", "dstports", "icmptype",
                 "specialtarget", "expire")
_IPV4 = re.compile(r"\A[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?\Z")


def _qubesd_rule(line: str) -> str:
    """A rule as qubesd states it back (measured on Qubes 4.3.1): in qubesd's
    own order, whatever order it was written in; a single port as a range; an
    IPv4 `dsthost` as `dst4` with its prefix length. A comment, which may hold
    spaces, comes last and is kept as it is."""
    line, sep, comment = line.partition("comment=")
    opts = {}
    for option in line.strip().split(" "):
        key, _, value = option.partition("=")
        if key == "dstports" and "-" not in value:
            value = f"{value}-{value}"
        if key == "dsthost" and _IPV4.match(value):
            key, value = "dst4", value if "/" in value else f"{value}/32"
        opts[key] = value
    order = [k for k in _QUBESD_ORDER if k in opts] + [k for k in opts if k not in _QUBESD_ORDER]
    return " ".join(f"{k}={opts[k]}" for k in order) + (f" comment={comment}" if sep else "")


class FakeVM:
    _INTERNAL = {"app", "name", "klass", "tags", "features", "volumes", "_props", "_power"}

    def __init__(self, app, name, klass="AppVM", tags=(), template=None, netvm=None,
                 provides_network=False, template_for_dispvms=False,
                 default_dispvm=None, label="gray", private=2 * GiB, root=10 * GiB,
                 power="Halted", features=None, memory=400, maxmem=4000, vcpus=2,
                 auto_cleanup=False, devices=()):
        d = self.__dict__
        d["app"], d["name"], d["klass"] = app, name, klass
        d["tags"] = FakeTags(self, tags)
        # A template or standalone with Qubes' agent reports it (`qrexec`):
        # every fake one has one unless a test gives its features.
        if features is None and klass in ("TemplateVM", "StandaloneVM"):
            features = {"qrexec": "1"}
        d["features"] = FakeFeatures(self, features)
        # As Qubes 4.3's classes have them: a template-based root is
        # copy-on-write and not kept; a disposable keeps nothing.
        own_root = klass in ("TemplateVM", "StandaloneVM", "AdminVM")
        d["volumes"] = {"private": FakeVolume(self, "private", private,
                                              save_on_stop=klass != "DispVM"),
                        "root": FakeVolume(self, "root", root, save_on_stop=own_root)}
        d["_notes"] = ""
        d["_power"] = power
        d["auto_cleanup"] = auto_cleanup
        d["_firewall"] = ["action=accept"]
        d["_devices"] = list(devices)
        # devices_denied, as admin.vm.device.denied.List gives it: one
        # encoded interface (7 characters) per entry.
        d["_denied"] = []
        props = {"label": FakeLabel(label), "netvm": netvm,
                 "provides_network": provides_network,
                 "default_dispvm": default_dispvm, "memory": memory,
                 "maxmem": maxmem, "vcpus": vcpus, "kernel": "6.x",
                 "autostart": False, "template_for_dispvms": template_for_dispvms,
                 "virt_mode": "pvh", "management_dispvm": None,
                 "guivm": None, "audiovm": None,
                 "visible_gateway": "10.137.0.5", "dns": "10.139.1.1",
                 "uuid": str(_uuid.uuid4()),
                 # qubesd's start_time: when the running domain started, empty
                 # while halted; a new value for each start.
                 "start_time": _start_stamp() if power in ("Running", "Paused") else ""}
        if klass in ("AppVM", "DispVM"):
            props["template"] = template
        for p in _CLASS_LACKS.get(klass, ()):
            props.pop(p, None)
        d["_props"] = props
        # Properties still following a default, as qubesd tracks them: a
        # qube created without an explicit netvm or default_dispvm follows the
        # global default and would move with it.
        d["_defaults"] = {"netvm", "default_dispvm", "kernel", "virt_mode", "guivm",
                          "audiovm", "management_dispvm"}

    # -- properties, the way qubesadmin exposes them
    def property_is_default(self, item):
        return item in self.__dict__["_defaults"]
    def property_list(self):
        if self.app.domains._any(self.__dict__["name"]) is not self:
            raise InjectedNotFound(f"QubesVMNotFoundError {self.__dict__['name']}")
        self.app._admin("admin.vm.property.List", None, self.__dict__["name"])
        self.app._maybe_fail("property_list")
        return sorted((set(_BASE_PROPS) | set(self._props)) - _CLASS_LACKS.get(self.klass, set()))

    def __getattr__(self, item):
        props = self.__dict__.get("_props", {})
        if item in props:
            app = self.__dict__["app"]
            app._admin("admin.vm.property.Get", item, self.__dict__["name"])
            if app.domains._any(self.__dict__["name"]) is not self:
                # Removed: qubesadmin turns qubesd's not-found into its
                # property-access error, as for any failed read.
                raise InjectedPropertyAccess(f"get.{item}: {self.__dict__['name']} is gone")
            app._maybe_fail(f"get.{item}")
            app._maybe_fail(f"get.{item}:{self.__dict__['name']}")
            return props[item]
        raise AttributeError(item)

    def __setattr__(self, key, value):
        if key not in self._props or key == "uuid":
            raise AttributeError(f"no such property {key}")
        self.app._admin("admin.vm.property.Set", key, self.__dict__["name"])
        self.app._maybe_fail(f"set.{key}")
        if key == "label":
            value = FakeLabel(value) if isinstance(value, str) else value
        if key in ("netvm", "default_dispvm", "template") and isinstance(value, str):
            # qubesd resolves a name server-side, over every qube: the policy
            # bounds which qube is written, never the value.
            if value:
                found = self.app.domains._any(value)
                if found is None:
                    raise InjectedNotFound("QubesVMNotFoundError")
                value = found
            else:
                value = None
        if key == "netvm" and value is not None:
            # qubesd 4.3.2, measured on the development box 2026-10-25:
            # a netvm must provide network, and no chain may loop.
            if not value._props.get("provides_network"):
                raise Injected(f"QubesValueError: The {value.name} qube does not provide network")
            up, seen = value, set()
            while up is not None and up.name not in seen:
                if up is self:
                    raise Injected("QubesValueError: Loops in network are unsupported")
                seen.add(up.name)
                up = up._props.get("netvm")
        if key == "provides_network" and not value and any(
                v._props.get("netvm") is self for v in self.app.domains._vms.values()):
            # Measured too: un-proxying a qube something still sits on.
            raise Injected("QubesValueError: The qube is still used by other qubes, change "
                           "theirs 'netvm' first")
        self._props[key] = value
        self.__dict__["_defaults"].discard(key)
        # qubesd applied it, and the reply was lost.
        self.app._maybe_fail(f"set.{key}.landed")

    # -- lifecycle
    def get_power_state(self):
        # qubesadmin answers "NA", never an exception, for a qube it cannot read;
        # a read failed under "power" or "power:<qube>" answers it too.
        try:
            self.app._admin("admin.vm.CurrentState", None, self.__dict__["name"])
        except Exception as e:
            # qubesadmin answers NA for a refused read too: its
            # QubesDaemonAccessError (the policy gate's PolicyRefused).
            if isinstance(e, PermissionError) or type(e).__name__ in (
                    "PolicyRefused", "PropertyRefused"):
                return "NA"
            raise
        if self.app.domains._any(self.__dict__["name"]) is not self:
            return "NA"
        try:
            self.app._maybe_fail("power")
            self.app._maybe_fail(f"power:{self.__dict__['name']}")
        except Injected:
            return "NA"
        return self._power

    def is_running(self):
        return self._power in ("Running", "Paused", "Transient")

    def start(self):
        self.app._admin("admin.vm.Start", None, self.__dict__["name"])
        self.app._maybe_fail("start")
        self._went_up()

    def shutdown(self, force=False, wait=False):
        """A request, as upstream's is: a paused qube refuses it, and a guest
        whose `ignores_shutdown` is set (root in it can make the kernel ignore
        a poweroff) keeps running."""
        self.app._admin("admin.vm.Shutdown", None, self.__dict__["name"])
        self.app._maybe_fail("shutdown")
        if self._power == "Paused" and not force:
            raise Injected("QubesVMNotRunningError: paused")
        if self.__dict__.get("ignores_shutdown"):
            return
        self._went_down()

    def _went_up(self):
        """A start: what its disk holds now is what a clone gets until it stops."""
        if not self.is_running():
            self.__dict__["_root_saved"] = dict(self.__dict__.setdefault("_root", {}))
            self._props["start_time"] = _start_stamp()
        self.__dict__["_power"] = "Running"

    def _went_down(self):
        """A stop, a kill included: Qubes commits a persistent root then."""
        self.__dict__.pop("_root_saved", None)
        self.__dict__["_power"] = "Halted"
        self._props["start_time"] = ""

    def committed_files(self) -> dict:
        """The files in the root a clone would copy now."""
        saved = self.__dict__.get("_root_saved")
        return dict(saved if saved is not None else self.__dict__.get("_root", {}))

    def run_service(self, service, user=None, autostart=True, **kw):
        """qubesadmin's run_service, as qubesadmin runs it in a qube: a `user`
        is refused (the policy's user=root decides). qmcp runs nothing in a
        qube; this is here so a test can show the policy refuses it."""
        name = self.__dict__["name"]
        if user:
            # qubesadmin in a qube (QubesRemote): the user is the policy's.
            raise ValueError("non-default user not possible for calls from VM")
        svc, _, sarg = service.partition("+")
        self.app._admin(svc, sarg, name)    # a qrexec call to the qube itself
        self.app.calls.append((name, "run_service", service, user))

    def get_notes(self) -> str:
        self.app._admin("admin.vm.notes.Get", None, self.__dict__["name"])
        self.app._maybe_fail("notes.get")
        return self.__dict__["_notes"]

    def set_notes(self, notes: str) -> None:
        self.app._admin("admin.vm.notes.Set", None, self.__dict__["name"])
        self.app._maybe_fail("notes.set")
        self.__dict__["_notes"] = notes

    @property
    def devices(self):
        """qubesadmin's `vm.devices[CLASS]`, over the "class:ident" entries of
        `_devices`: `get_assigned_devices()` lists one class's. A read of them
        fails under the key "devices:<qube>"."""
        app, name = self.__dict__["app"], self.__dict__["name"]
        entries = self.__dict__["_devices"]

        class _Class:
            def __init__(self, cls):
                self.cls = cls

            def get_assigned_devices(self):
                app._admin(f"admin.vm.device.{self.cls}.Assigned", None, name)
                app._maybe_fail("devices")
                app._maybe_fail(f"devices:{name}")
                return [e for e in entries if str(e).startswith(self.cls + ":")]

        return {cls: _Class(cls) for cls in ("pci", "usb", "block", "mic")}

    def root_files(self) -> dict:
        """What the fake keeps on the qube's root: a copy of a template or a
        standalone takes it (`committed_files`)."""
        return dict(self.__dict__.setdefault("_root", {}))

    def kill(self):
        self.app._admin("admin.vm.Kill", None, self.__dict__["name"])
        self.app._maybe_fail("kill")
        if not self.is_running():
            raise Injected("QubesVMNotStartedError")
        self._went_down()
        if self.__dict__.get("auto_cleanup"):
            self.app.domains._drop(self.name)

    def pause(self):
        self.app._admin("admin.vm.Pause", None, self.__dict__["name"])
        self.__dict__["_power"] = "Paused"

    def unpause(self):
        self.app._admin("admin.vm.Unpause", None, self.__dict__["name"])
        self.__dict__["_power"] = "Running"


class FakeDomains:
    def __init__(self, app):
        self.app = app
        self._vms: dict = {}
        self._hidden: dict = {}
        self.lookups = 0

    def _add(self, vm, hidden=False):
        (self._hidden if hidden else self._vms)[vm.name] = vm
        return vm

    def _drop(self, name):
        self._vms.pop(name, None)
        self._hidden.pop(name, None)

    def _any(self, name):
        return self._vms.get(name) or self._hidden.get(name)

    def _visible(self, hidden=False) -> dict:
        """The domain list as the caller gets it. qubesd filters admin.vm.List
        by the caller's policy, qube by qube (measured on Qubes 4.3.2: with 24
        qubes in dom0, a caller scoped to one tag listed dom0 and its one qube): with a gate installed, a qube the policy does not let the caller
        list is no qube for it, and looking it up is a KeyError."""
        vms = {**self._vms, **self._hidden} if hidden else dict(self._vms)
        gate = self.app.__dict__.get("policy_gate")
        if gate is None:
            return vms
        gate.check("admin.vm.List", None, "dom0")
        return {n: v for n, v in vms.items()
                if gate.decide("admin.vm.List", None, n) == "allow"}

    def __iter__(self):
        return iter(list(self._visible().values()))

    def values(self):
        return list(self._visible().values())

    def __contains__(self, name):
        self.lookups += 1
        key = getattr(name, "name", name)
        self.app._maybe_fail(f"lookup:{key}")      # the domain list could not be read
        return key in self._visible()

    def __getitem__(self, name):
        self.lookups += 1
        return self._visible()[getattr(name, "name", name)]

    def __delitem__(self, name):
        self.app._admin("admin.vm.Remove", None, name)
        self.app._maybe_fail("remove")
        vm = self._vms[name]
        if vm.is_running():
            raise Injected("QubesVMNotHaltedError")
        if any(v._props.get("netvm") is vm for v in self._vms.values()):
            # qubesd 4.3.2, measured on the development box 2026-10-25: a
            # network still in use, halted or not, is not removed.
            raise Injected(f"QubesVMInUseError: Domain is in use: '{name}'")
        # qubesd's own check (qubes/app.py, on domain-pre-delete): a qube a
        # global setting, or another qube's template or default disposable
        # template, names is in use too.
        a = self.app.__dict__
        if any(a.get(p) is vm for p in FakeApp._GLOBALS) or any(
                v is not vm and (v._props.get("template") is vm
                                 or v._props.get("default_dispvm") is vm)
                for v in self._vms.values()):
            raise Injected(f"QubesVMInUseError: Domain is in use: '{name}'")
        self._drop(name)

    def clear_cache(self):
        self._vms.update(self._hidden)
        self._hidden.clear()


class CachedDomains:
    """qubesadmin's VMCollection as one process sees it (v4.3.35): the list
    is read from qubesd at the first access and reused until `clear_cache()`.
    `FakeDomains` answers from the live fleet on every access, so a decision
    taken on a list read before a lock wait cannot fail a test against it;
    `ProcApp` gives each simulated service process one of these."""

    def __init__(self, base):
        self.base, self._list = base, None

    def refresh_cache(self, force=False):
        if force or self._list is None:
            self._list = self.base._visible(hidden=True)

    def clear_cache(self, invalidate_name=None):
        self._list = None

    def __iter__(self):
        self.refresh_cache()
        return iter(list(self._list.values()))

    def values(self):
        self.refresh_cache()
        return list(self._list.values())

    def __contains__(self, item):
        self.refresh_cache()
        return getattr(item, "name", item) in self._list

    def __getitem__(self, item):
        key = getattr(item, "name", item)
        if key not in self:
            raise KeyError(key)
        return self._list[key]

    def __delitem__(self, item):
        self.base.__delitem__(getattr(item, "name", item))
        self.clear_cache()

    @property
    def lookups(self):
        return self.base.lookups

    @lookups.setter
    def lookups(self, v):
        self.base.lookups = v


class ProcApp:
    """The app one service process in qmcp-mgmt holds: its own cached domain list
    (`CachedDomains`) over the shared fleet."""

    def __init__(self, base):
        object.__setattr__(self, "_b", base)
        object.__setattr__(self, "domains", CachedDomains(base.domains))

    def __getattr__(self, k):
        return getattr(object.__getattribute__(self, "_b"), k)

    def __setattr__(self, k, v):
        setattr(object.__getattribute__(self, "_b"), k, v)


_GlobalRead = collections.namedtuple("_GlobalRead", "method arg")


class FakeApp:
    def __init__(self):
        self.domains = FakeDomains(self)
        self.fail: set = set()
        self.fail_plan: dict = {}
        #: Every key `_maybe_fail` was asked about, counted: a test that fails a
        #: key no call reads proves nothing, and can check that it was read.
        self.reads = collections.Counter()
        #: The failures it raised, by key: a position past the reads a call makes
        #: injects nothing, and a test that needs a failure can check one fired.
        self.failed = collections.Counter()
        self.default_netvm = None
        self.default_dispvm = None
        self.default_template = None
        # The other global settings that name a qube (`qubes-prefs`).
        self.management_dispvm = None
        self.updatevm = None
        self.clockvm = None
        self.default_guivm = None
        self.default_audiovm = None
        self._disp_counter = 1000
        self.calls: list = []
        #: Every tag add, in order: (qube, its tags right after). What a qube
        #: wore at each moment of its creation is read from here.
        self.tag_log: list = []
        #: tests/policy_gate.py's gate, when a test installs one: every qubesd
        #: call is asked of the 2.0 policy first.
        self.policy_gate = None

    #: The global settings qubesadmin reads with admin.property.Get on dom0.
    _GLOBALS = frozenset({"default_netvm", "default_dispvm", "default_template",
                          "management_dispvm", "updatevm", "clockvm", "default_guivm",
                          "default_audiovm"})

    def __getattribute__(self, item):
        if item in FakeApp._GLOBALS:
            d = object.__getattribute__(self, "__dict__")
            if d.get("_server_side", 0) == 0:
                # A read of the caller's: logged, and asked of the 2.0 policy.
                d.setdefault("global_reads", []).append(
                    _GlobalRead("admin.property.Get", item))
                gate = d.get("policy_gate")
                if gate is not None:
                    gate.check("admin.property.Get", item, "dom0")
        return object.__getattribute__(self, item)

    @property
    def global_reads(self) -> list:
        return self.__dict__.setdefault("global_reads", [])

    def _server(self, item):
        """A global setting qubesd itself reads (a create's defaults): no call
        of the caller's."""
        self.__dict__["_server_side"] = self.__dict__.get("_server_side", 0) + 1
        try:
            return getattr(self, item)
        finally:
            self.__dict__["_server_side"] -= 1

    #: qmcp-mgmt's feature tag-created-vm-with, set at install: qubesd puts
    #: these on every qube the caller creates, before any reply. The marker
    #: by default, which every create's stamp requires; a test of the policy
    #: sets both with the gate.
    created_with: tuple = ("mcp-ai",)

    def _birth_tags(self, vm):
        for tag in self.created_with:
            vm.__dict__["tags"]._tags.add(tag)
            self.tag_log.append((vm.__dict__["name"], frozenset(vm.__dict__["tags"]._tags)))

    def _admin(self, method, arg, target):
        """Ask the 2.0 policy about a qubesd call, when a gate is installed."""
        gate = self.__dict__.get("policy_gate")
        if gate is not None:
            gate.check(method, arg, target)

    def fail_reads(self, key, pattern: str):
        """Fail some of the reads under `key`, in order: "ok fail" lets the
        first through and fails the second; reads after the pattern succeed."""
        self.fail_plan[key] = collections.deque(w == "fail" for w in pattern.split())

    def _maybe_fail(self, key):
        self.reads[key] += 1
        plan = self.fail_plan.get(key)
        planned = plan.popleft() if plan else False
        if key in self.fail or planned:
            self.failed[key] += 1
            if key.startswith("get."):
                raise InjectedPropertyAccess(f"{key} failed: {SECRET}")
            raise Injected(f"{key} failed: {SECRET}")

    def vm(self, name, labelled=True, **kw):
        """A qube as a test fleet has it. `labelled` (the default) gives it the
        `qmcp-id` label dom0 writes on every qube it brings into AI space or
        badges, set to its own UUID, unless `features` already names one: a
        fixture stands for a fleet qmcp built. A test of the restore check
        passes `labelled=False`, or a label naming another UUID."""
        vm = self.domains._add(FakeVM(self, name, **kw))
        if labelled and "qmcp-id" not in dict.keys(vm.features):
            dict.__setitem__(vm.features, "qmcp-id", vm._props["uuid"])
        return vm

    # -- creates
    def add_new_vm(self, klass, name, label, template=None, pool=None, pools=None):
        tname = getattr(template, "name", template)
        verb = "CreateInPool" if (pool or pools) else "Create"
        self._admin(f"admin.vm.{verb}.{klass}", tname or "", "dom0")
        self._maybe_fail("add_new_vm")
        self.created_pools = dict(pools or {})
        if not _NAME_RE.match(name):
            raise Injected("QubesValueError: invalid name")
        if name in self.domains._vms:
            raise Injected("QubesValueError: exists")
        # qubesd resolves the template's name server-side.
        tpl = self.domains._any(template) if isinstance(template, str) else template
        if isinstance(template, str) and tpl is None:
            raise InjectedNotFound("QubesVMNotFoundError")
        if klass == "DispVM":
            # Upstream DispVM.__init__ copies the template's tags, features and
            # cloneable properties (provides_network included), and takes its
            # network from it.
            return self.domains._add(FakeVM(
                self, name, klass="DispVM", template=tpl, label=label, tags=tpl.tags.raw(),
                features=dict(tpl.features), netvm=tpl._props["netvm"],
                provides_network=tpl._props["provides_network"],
                default_dispvm=tpl._props["default_dispvm"],
                private=tpl.volumes["private"].size))
        # qubesd's own defaults: no call of the caller's. An AppVM created
        # with no template is built on Qubes' default template, as qubesd's
        # AppVM.template property defaults to it.
        netvm, dd = self._server("default_netvm"), self._server("default_dispvm")
        if klass == "AppVM" and tpl is None:
            tpl = self._server("default_template")
            if tpl is None:
                raise Injected("QubesValueError: no default template")
        vm = self.domains._add(FakeVM(self, name, klass=klass, template=tpl, label=label,
                                      netvm=netvm, default_dispvm=dd))
        self._birth_tags(vm)
        for volume, pool_name in (pools or {}).items():
            vm.volumes[volume].pool = pool_name
        return vm

    def clone_vm(self, src, new_name, new_cls=None, *, pool=None, pools=None,
                 ignore_errors=False, ignore_volumes=None, ignore_devices=False):
        """qubesadmin's clone_vm (4.3.35): create `new_cls` (default: the
        source's class), then copy properties, the label, tags but
        `created-by-*`, features, the firewall and device assignments, then
        every persistent volume not in `ignore_volumes`."""
        self._maybe_fail("clone_vm")
        if isinstance(src, str):
            src = self.domains[src]
        klass0 = new_cls or src.klass
        tpl0 = src._props.get("template") if klass0 in ("AppVM", "DispVM") else None
        self._admin(f"admin.vm.{'CreateInPool' if (pool or pools) else 'Create'}.{klass0}",
                    getattr(tpl0, "name", "") or "", "dom0")

        p = src._props
        klass = new_cls or src.klass
        ignore = set(ignore_volumes or ())
        tags = [t for t in src.tags if not t.startswith("created-by-")]
        vm = FakeVM(self, new_name, klass=klass,
                    template=p.get("template") if klass in ("AppVM", "DispVM") else None,
                    netvm=p.get("netvm"),
                    provides_network=p.get("provides_network", False),
                    template_for_dispvms=p.get("template_for_dispvms", False),
                    default_dispvm=p.get("default_dispvm"), label=p["label"].name,
                    private=2 * GiB if "private" in ignore else src.volumes["private"].size,
                    root=src.volumes["root"].size,
                    features=dict(src.features),
                    devices=() if ignore_devices else src.__dict__["_devices"])
        # qubesadmin's clone_vm copies the firewall too.
        vm.__dict__["_firewall"] = list(src.__dict__["_firewall"])
        if "root" not in ignore and klass in ("TemplateVM", "StandaloneVM"):
            vm.__dict__["_root"] = src.committed_files()
        self.domains._add(vm)
        self._birth_tags(vm)
        # What qubesadmin's clone_vm asks qubesd for, in its order: the
        # properties, then the features and the firewall, then the tags.
        for prop in sorted(p for p in src._props if p not in ("uuid", "start_time", "template")):
            self._admin("admin.vm.property.Get", prop, src.name)
            self._admin("admin.vm.property.Set", prop, new_name)
        for key in dict.keys(src.features):
            self._admin("admin.vm.feature.Set", key, new_name)
        self._admin("admin.vm.firewall.Get", None, src.name)
        self._admin("admin.vm.firewall.Set", None, new_name)
        # One by one, in the order admin.vm.tag.List gives them (sorted), as
        # qubesadmin does, right after the create: `ai-managed` lands first.
        for tag in tags:
            vm.tags.add(tag)
        return vm

    # -- the raw admin calls the disposable path uses
    def qubesd_call(self, dest, method, arg=None, payload=None):
        self.calls.append((dest, method, arg))
        self._admin(method, arg, dest)
        self._maybe_fail(method)
        if method == "admin.vm.CreateDisposable":
            dvmt = self.domains._vms[dest]
            self._disp_counter += 1
            name = f"disp{self._disp_counter}"
            # qubesd's DispVM.__init__ copies only the properties the
            # template set explicitly (`clone_properties` copies `_attr_name`,
            # core-admin qubes/__init__.py): a template whose netvm follows
            # the global default gives a disposable that follows it too, and
            # moves with it (measured on Qubes 4.3, 2026-12-23).
            follows = "netvm" in dvmt.__dict__["_defaults"]
            vm = FakeVM(self, name, klass="DispVM", tags=dvmt.tags.raw(), template=dvmt,
                        netvm=self._server("default_netvm") if follows else dvmt._props["netvm"],
                        provides_network=dvmt._props["provides_network"],
                        features=dict(dvmt.features),
                        default_dispvm=dvmt._props["default_dispvm"],
                        private=dvmt.volumes["private"].size, auto_cleanup=True)
            if not follows:
                vm.__dict__["_defaults"].discard("netvm")
            self.domains._add(vm, hidden=True)
            # qubesd adds created-by-<caller>, and its admin extension then
            # the caller's tag-created-vm-with tags (measured on Qubes 4.3,
            # core-admin 4.3.53, 2026-12-22).
            self._birth_tags(vm)
            return name.encode()
        if method == "admin.vm.List":
            # Filtered by the caller's policy, as qubesd filters it (and as
            # the client's list is, `_visible`).
            names = list(self.domains._visible(hidden=True))
            return "\n".join(f"{n} class=AppVM state=Halted" for n in names).encode()
        vm = self.domains._any(dest)
        if vm is None:
            # qubesadmin raises its QubesVMNotFoundError, a KeyError.
            raise InjectedNotFound("QubesVMNotFoundError")
        if method == "admin.vm.device.denied.List":
            return "\n".join(vm.__dict__["_denied"]).encode()
        if method == "admin.vm.device.denied.Add":
            # qubesd's add: the payload's interfaces, 7 characters each with
            # no separator; duplicates within it refused; already-denied ones kept.
            text = (payload or b"").decode("ascii")
            add = [text[i:i + 7] for i in range(0, len(text), 7)]
            if len(set(add)) != len(add) or any(len(a) != 7 for a in add):
                raise Injected("ProtocolError")
            for a in add:
                if a not in vm.__dict__["_denied"]:
                    vm.__dict__["_denied"].append(a)
            return b""
        if method == "admin.vm.tag.Get":
            return b"1" if arg in vm.tags else b"0"
        if method == "admin.vm.tag.List":
            return "\n".join(sorted(vm.tags)).encode()
        if method == "admin.vm.tag.Set":
            vm.tags.add(arg)
            return b""
        if method == "admin.vm.tag.Remove":
            vm.tags.discard(arg)
            return b""
        if method == "admin.vm.property.Get" and arg == "devices_denied":
            # qubesd's property: the interfaces joined, 7 characters each.
            text = "".join(vm.__dict__["_denied"])
            return f"default={not text} type=str {text}".encode()
        if method == "admin.vm.property.Get" and arg == "auto_cleanup":
            return f"default=False type=bool {vm.__dict__['auto_cleanup']}".encode()
        if method == "admin.vm.property.Set" and arg == "auto_cleanup":
            self._maybe_fail("set.auto_cleanup")
            vm.__dict__["auto_cleanup"] = (payload or b"").decode() == "True"
            return b""
        if method == "admin.vm.property.Get":
            value = vm._props.get(arg)
            text = "" if value is None else getattr(value, "name", str(value))
            dflt = arg in vm.__dict__["_defaults"]
            return f"default={dflt} type=vm {text}".encode()
        if method == "admin.vm.property.Set":
            text = (payload or b"").decode()
            vm._props[arg] = None if text == "" else self.domains._any(text)
            vm.__dict__["_defaults"].discard(arg)
            return b""
        if method == "admin.vm.feature.Get":
            vm.features._read()
            if not dict.__contains__(vm.features, arg):
                raise Injected("QubesFeatureNotFoundError")
            return str(dict.__getitem__(vm.features, arg)).encode()
        if method == "admin.vm.feature.Set":
            vm.features[arg] = (payload or b"").decode()
            return b""
        if method == "admin.vm.firewall.Get":
            return "".join(f"{r}\n" for r in vm.__dict__["_firewall"]).encode()
        if method == "admin.vm.firewall.Set":
            lines = [l for l in (payload or b"").decode("ascii").splitlines() if l]
            vm.__dict__["_firewall"] = [_qubesd_rule(l) for l in lines]
            return b""
        if method == "admin.vm.Kill":
            vm.kill()
            return b""
        if method == "admin.vm.Remove":
            if vm.is_running():
                raise Injected("QubesVMNotHaltedError")
            self.domains._drop(dest)
            return b""
        raise Injected(f"unexpected call {method}")


def standard_fleet() -> FakeApp:
    """The fleet most tests start from. Names describe roles."""
    app = FakeApp()
    app.vm("dom0", klass="AdminVM")
    fw = app.vm("sys-firewall", provides_network=True)
    app.default_netvm = fw
    app.vm("mcp-control", netvm=fw)
    app.vm("personal", netvm=fw)
    ddvm = app.vm("default-dvm", template_for_dispvms=True, netvm=fw)
    app.default_dispvm = ddvm
    app.default_template = app.vm("debian-13", klass="TemplateVM")
    app.vm("ai-debian-13", klass="TemplateVM", tags={"ai-managed"})
    app.vm("ai-tpl-g", klass="TemplateVM", tags={"ai-managed", "qmcp-guarded"})
    router = app.vm("ai-net-router", provides_network=True, netvm=fw,
                    tags={"ai-managed", "qmcp-guarded"}, features={"qubes-firewall": "1"})
    app.vm("ai-gw-unbadged", provides_network=True, netvm=fw, tags={"ai-managed"})
    app.vm("ai-work", template=app.domains["ai-debian-13"], netvm=router,
           tags={"ai-managed", "operator-note"},
           default_dispvm=ddvm, power="Running")
    app.vm("ai-work2", template=app.domains["ai-debian-13"], netvm=None, tags={"ai-managed"})
    app.vm("ai-on-operator-tpl", template=app.domains["debian-13"], netvm=router,
           tags={"ai-managed"})
    app.vm("ai-dvm", template=app.domains["ai-debian-13"], template_for_dispvms=True,
           netvm=router, tags={"ai-managed"})
    app.vm("ai-dvm-g", template=app.domains["ai-debian-13"], template_for_dispvms=True,
           netvm=None, tags={"ai-managed", "qmcp-guarded"})
    app.vm("ai-sink", tags={"ai-dump"})
    return app
