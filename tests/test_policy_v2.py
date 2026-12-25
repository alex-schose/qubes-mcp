"""Offline matrix for 2.0's rulebook, policy/30-qmcp.policy, on qrexec's REAL parser.

2.0 moves every qmcp service into the qube qmcp-mgmt and leaves dom0 this one
file. This suite checks what the
move changes, written from the design and not from the file:

- qmcp-mgmt reads only its scope (ai-managed, qmcp-birth, qmcp-adopt) and the
  qubes the operator gave qmcp-use; writes only its scope; sets only named
  properties; creates; reads its own policy file and live answers; and
  nothing else, devices included but the
  add-only deny list;
- its Admin API lines outrank the hold and the block, so it can still read,
  hold and release a held or blocked qube;
- nothing reaches qmcp-mgmt but the hub's and the leads' qmcp services,
  dialogs included;
- the hub and the leads call those services on qmcp-mgmt by name, never on
  dom0;
- the rest of the rulebook (the hard denies, the slots, the leads' services,
  AI space's limits, the hub, the copy dialog) decides what the design says,
  beside upstream's files and beside a careless later file that allows nearly
  everything (the rulebook matrix);
- every rule line decides a case, and removing it changes an answer; every
  slot has exactly its own block; the sections stay in their order.

The parser is required: without python3-qrexec this suite cannot run, and a
gate that cannot run must not pass.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import tempfile
import unittest
from unittest import mock
import sys
import uuid

from qrexec.exc import AccessDenied, RequestError
from qrexec.policy.parser import StringPolicy, FilePolicy, Request

HERE = pathlib.Path(__file__).resolve().parent
OURS = HERE.parent / "policy" / "30-qmcp.policy"
UPSTREAM = pathlib.Path(os.environ.get("QMCP_POLICY_BASELINE")
                        or HERE / "data" / "upstream-policy-4.3")
sys.path.insert(0, str(HERE.parent / "policy"))
import instance  # noqa: E402

ADMIN_METHODS = [m for m in (HERE / "data" / "qubesd-admin-methods-4.3.txt")
                 .read_text().split() if m]

HUB, MGMT = "mcp-control", "qmcp-mgmt"
AI, G = "ai-managed", "qmcp-guarded"
SCOPE = ["ai-managed", "qmcp-birth", "qmcp-adopt"]
USE = "qmcp-use"

WRAPPERS = ["qmcp.ListAIManagedQubes", "qmcp.GetPropertyAIManaged",
            "qmcp.SetPropertyAIManaged", "qmcp.SetFeatureAIManaged",
            "qmcp.LifecycleAIManaged", "qmcp.SpawnAIManagedQube",
            "qmcp.CloneAIManagedQube", "qmcp.SpawnDisposableAIManaged",
            "qmcp.GetPoolStats",
            "qmcp.SubmitProposal", "qmcp.ProposalStatus"]
HUB_ONLY = {"qmcp.SubmitProposal", "qmcp.ProposalStatus"}
LEAD_WRAPPERS = [w for w in WRAPPERS if w not in HUB_ONLY]

#: What qmcp-mgmt reads, writes and creates.
READS = ["admin.vm.CurrentState", "admin.vm.property.Get", "admin.vm.property.GetAll",
         "admin.vm.property.List", "admin.vm.tag.List", "admin.vm.tag.Get",
         "admin.vm.feature.Get", "admin.vm.feature.List", "admin.vm.feature.CheckWithTemplate",
         "admin.vm.volume.List",
         "admin.vm.volume.Info", "admin.vm.firewall.Get", "admin.vm.List", "admin.Events"]
WRITES = ["admin.vm.Start", "admin.vm.Shutdown", "admin.vm.Kill", "admin.vm.Pause",
          "admin.vm.Unpause", "admin.vm.Remove", "admin.vm.feature.Set",
          "admin.vm.feature.Remove", "admin.vm.tag.Set+ai-managed", "admin.vm.tag.Remove+qmcp-birth",
          "admin.vm.firewall.Set", "admin.vm.firewall.Reload", "admin.vm.volume.Resize", "admin.vm.CreateDisposable",
          "admin.vm.notes.Set"]
PROPS = ["label", "memory", "maxmem", "vcpus", "netvm", "template", "default_dispvm",
         "template_for_dispvms", "provides_network", "autostart", "include_in_backups",
         "default_user", "qrexec_timeout", "shutdown_timeout", "debug", "keyboard_layout",
         "stubdom_mem", "auto_cleanup"]
#: Every other property Qubes 4.3 defines (qubes/vm/*.py on release4.3), but
#: relayvm, which is no qube property there.
NEVER_PROPS = ["guivm", "audiovm", "management_dispvm", "virt_mode", "kernel", "kernelopts",
               "mac", "ip", "ip6", "devices_denied", "installed_by_rpm", "updateable",
               "backup_timestamp", "name", "uuid", "qid", "dispid",
               "bootmode", "appvm_default_bootmode"]
#: Every tag qmcp-mgmt puts on a qube (tag.Set's allowlist).
SLOTS = [f"p{i:02d}" for i in range(16)]
SET_TAGS = (["ai-managed", "ai-dump", "qmcp-guarded", "qmcp-blocked", "qmcp-quarantine",
             "mcp-held", "mcp-ai", "anon-vm", "whonix-updatevm", "qmcp-proxy", "qmcp-lead"] + [f"qmcp-lead-{p}" for p in SLOTS[1:]]
            + [f"qmcp-proj-{p}" for p in SLOTS] + [f"qmcp-dump-{p}" for p in SLOTS]
            + [f"qmcp-model-{p}" for p in SLOTS[1:]])
#: What it may take off besides: the entry tags and 1.x's fixed-name leftovers.
REMOVE_TAGS = [t for t in SET_TAGS if t not in ("anon-vm", "whonix-updatevm", "mcp-ai", "ai-dump")] + ["qmcp-birth", "qmcp-adopt", "qmcp-stopped", "qmcp-hubblind",
                          "qmcp-anon", "qmcp-open", "qmcp-open-fw", "ai-exec", "ai-net", "ai-full"]
#: Tags it must never take off: Qubes' and Whonix's that stock policy routes
#: on, the operator's, and another instance's.
NEVER_REMOVE = ["whonix-updatevm", "anon-vm", "anon-gateway", "qmcp-use", "mcp-mgmt", "mcp-ai", "ai-dump",
                "backup-restore-mgmt", "backup-restore-in-progress", "created-by-mcp-control",
                "qmcp-owner_mcp-control", "work-managed", "work-lead", "sdwdate-gui-client"]
#: Tags it must never put on: Qubes' own that stock policy routes on, the ones
#: only the operator or qubesd writes, provenance (a feature in 2.0), and
#: another instance's.
NEVER_TAGS = ["backup-restore-mgmt", "backup-restore-in-progress", "backup-restore-storage",
              "anon-gateway", "qmcp-use", "qmcp-birth", "qmcp-adopt", "mcp-mgmt",
              "qmcp-owner_mcp-control", "qmcp-tombstone_x", "qmcp-lead-p16", "qmcp-open",
              "work-managed", "work-lead", "work-lead-p01", "work-proj-p01", "guivm-x"]
CREATES = ["admin.vm.Create.AppVM", "admin.vm.Create.StandaloneVM",
           "admin.vm.Create.TemplateVM", "admin.vm.CreateInPool.AppVM",
           "admin.vm.CreateInPool.StandaloneVM", "admin.vm.CreateInPool.TemplateVM"]
MGMT_BOOT = ["qubes.GetDate", "qubes.SyncAppMenus",
             "qubes.NotifyTools", "qubes.NotifyUpdates", "qubes.FeaturesRequest",
             "qubes.GetRandomizedTime"]
#: The services stock Qubes answers with a dialog between two qubes; qmcp
#: answers them the same way outside the project slots.
DIALOG = ("qubes.Filecopy", "qubes.ClipboardPaste", "qubes.OpenInVM", "qubes.OpenURL",
          "qubes.StartApp", "qubes.GetImageRGBA")
INTO_MGMT = ["qubes.Filecopy", "qubes.ClipboardPaste", "qubes.OpenInVM", "qubes.OpenURL",
             "qubes.StartApp", "qubes.VMShell", "qubes.ConnectTCP", "qubes.SomethingNew",
             "admin.vm.List"]


def _dom(type_="AppVM", tags=(), dvmt=False, dd=None):
    return {"tags": list(tags), "type": type_, "template_for_dispvms": dvmt,
            "default_dispvm": dd, "icon": "", "internal": False,
            "power_state": "Running", "uuid": str(uuid.uuid4())}


FLEET = {
    "dom0": _dom("AdminVM"),
    HUB: _dom(),
    MGMT: _dom(tags=["mcp-mgmt"]),
    "qmcp-mgmt-tpl": _dom("TemplateVM", tags=["mcp-mgmt"]),
    "ai-work": _dom(tags=[AI]),
    "ai-born": _dom(tags=["qmcp-birth"]),
    "ai-adopted": _dom(tags=["qmcp-adopt"]),
    "ai-tpl-g": _dom("TemplateVM", tags=[AI, G]),
    "ai-dvm": _dom(tags=[AI, "mcp-ai"], dvmt=True),
    "lead-p01": _dom(tags=[AI, "qmcp-lead", "qmcp-lead-p01"]),
    "w-p01-a": _dom(tags=[AI, "qmcp-proj-p01"]),
    "w-p01-b": _dom(tags=[AI, "qmcp-proj-p01"]),
    "w-p02-a": _dom(tags=[AI, "qmcp-proj-p02"]),
    "w-p00-a": _dom(tags=[AI, "qmcp-proj-p00"]),
    "w-p00-b": _dom(tags=[AI, "qmcp-proj-p00"]),
    "w-p15-a": _dom(tags=[AI, "qmcp-proj-p15"]),
    "w-p15-b": _dom(tags=[AI, "qmcp-proj-p15"]),
    "lead-p15": _dom(tags=[AI, "qmcp-lead", "qmcp-lead-p15"]),
    "w-p01-held": _dom(tags=[AI, "qmcp-proj-p01", "qmcp-quarantine", "mcp-held"]),
    "w-p01-blocked": _dom(tags=[AI, "qmcp-proj-p01", "qmcp-blocked", "mcp-held"]),
    "sink-p01": _dom(tags=["ai-dump", "qmcp-dump-p01"]),
    # A 2.0 sink: qmcp-mgmt made or badged it, so it wears mcp-ai.
    "sink2-p01": _dom(tags=["ai-dump", "qmcp-dump-p01", "mcp-ai"], dd="default-dvm"),
    # A sink in qmcp-mgmt's sight (seen, never removed or run in),
    # and one that wrongly wears ai-managed too.
    "sink3-p01": _dom(tags=["ai-dump", "qmcp-dump-p01", "mcp-ai", "qmcp-birth"]),
    "sink-hybrid": _dom(tags=["ai-dump", "ai-managed", "mcp-ai"]),
    "sink-member": _dom(tags=["ai-dump", "qmcp-dump-p01", "qmcp-proj-p01", "mcp-ai", "qmcp-birth"]),
    "sink-wx": _dom(tags=["ai-dump", "qmcp-dump-p01", "mcp-ai", "anon-vm", "sdwdate-gui-client"],
                    dd="default-dvm"),
    "gw-use": _dom(tags=[USE]),
    "gw-sa-use": _dom("StandaloneVM", tags=[USE]),
    "dvm-use": _dom("DispVM", tags=[USE]),
    "ai-disp": _dom("DispVM", tags=[AI, "mcp-ai"]),
    "remote-use": _dom("RemoteVM", tags=[USE]),
    # Disposable templates mid-birth or mid-adopt: in scope only by the entry tag.
    "born-blocked-dvm": _dom(tags=["qmcp-birth", "qmcp-blocked", "mcp-held"], dvmt=True),
    "adopt-held-dvm": _dom(tags=["qmcp-adopt", "qmcp-quarantine", "mcp-held"], dvmt=True),
    # Its default disposable template is held: a bare @dispvm resolves to it.
    "pers-dd": _dom(dd="born-blocked-dvm"),
    # Held as 1.x left it: no mcp-held (before the migration adds it).
    "bare-held-dvm": _dom(tags=["qmcp-quarantine"], dvmt=True),
    "bare-blocked-dvm": _dom(tags=["qmcp-blocked"], dvmt=True),
    "old-held": _dom(tags=[AI, "qmcp-quarantine"]),
    # An AI disposable template as 1.x left it: no mcp-ai.
    "old-ai-dvm": _dom(tags=[AI], dvmt=True),
    # Out of scope, a slot badge left on: what a revoke may leave routing.
    "only-p01": _dom(tags=["qmcp-proj-p01"]),
    # A slot badge without ai-managed: what a badge order that went wrong
    # leaves (the badge order).
    "born-p01": _dom(tags=["qmcp-birth", "qmcp-proj-p01"]),
    "ai-tpl": _dom("TemplateVM", tags=[AI]),
    "ai-sa": _dom("StandaloneVM", tags=[AI, "mcp-ai"]),
    # A guarded StandaloneVM: its root is its whole system, and the policy
    # cannot tell it from a guarded template's root (no tag-and-type rule).
    "ai-sa-g": _dom("StandaloneVM", tags=[AI, G, "mcp-ai"]),
    # A lead between its stamp and the create's last step: ai-managed and
    # qmcp-birth both on.
    "lead-mid": _dom(tags=[AI, "qmcp-birth", "mcp-ai", "qmcp-lead", "qmcp-lead-p02"]),
    "ai-remote": _dom("RemoteVM", tags=[AI]),
    "born-tpl": _dom("TemplateVM", tags=["qmcp-birth"]),
    "adopt-tpl": _dom("TemplateVM", tags=["qmcp-adopt"]),
    # In scope by the entry tag only, its default disposable template the
    # operator's: stock @dispvm would allow it with no dialog.
    "born-dd": _dom(tags=["qmcp-birth"], dd="default-dvm"),
    "adopt-dd": _dom(tags=["qmcp-adopt"], dd="default-dvm"),
    # Whonix: what its addon tags from the whonix-gw and whonix-ws features.
    "sys-whonix": _dom(tags=["anon-gateway", "sdwdate-gui-server"]),
    "anon-wk": _dom(tags=["anon-vm", "sdwdate-gui-client"]),
    "ai-anon-wk": _dom(tags=[AI, "mcp-ai", "anon-vm", "sdwdate-gui-client"]),
    "ai-anon-gw": _dom(tags=[AI, "mcp-ai", "anon-gateway", "sdwdate-gui-server"]),
    "born-anon-gw": _dom(tags=["qmcp-birth", "anon-gateway", "sdwdate-gui-server"]),
    "adopt-anon-gw": _dom(tags=["qmcp-adopt", "anon-gateway", "sdwdate-gui-server"]),
    # Out of scope, the sticky marker still on (only the operator takes it off).
    "ex-ai-gw": _dom(tags=["mcp-ai", "anon-gateway", "sdwdate-gui-server"]),
    # In AI space without the marker yet (mid-adopt, or before migrate step 3).
    "ai-gw-nomarker": _dom(tags=[AI, "anon-gateway", "sdwdate-gui-server"]),
    "ex-ai-dd": _dom(tags=["mcp-ai"], dd="default-dvm"),
    # A second instance's Whonix gateway, disposable source and template.
    "work-anon-gw": _dom(tags=["work-managed", "mcp-ai", "anon-gateway", "sdwdate-gui-server"]),
    "work-born-dd": _dom(tags=["work-birth"], dd="default-dvm"),
    "work-tpl": _dom("TemplateVM", tags=["work-managed"]),
    "tpl-use": _dom("TemplateVM", tags=[USE]),
    "personal": _dom(),
    "debian-13": _dom("TemplateVM"),
    "sys-net": _dom(),
    "sys-usb": _dom(),
    "default-dvm": _dom(dvmt=True),
    # A second instance, "work", rendered from ours by policy/instance.py.
    "qmcp-mgmt-work": _dom(tags=["mcp-mgmt"]),
    "qmcp-mgmt-tpl-work": _dom("TemplateVM", tags=["mcp-mgmt"]),
    "mcp-control-work": _dom(),
    "work-w1": _dom(tags=["work-managed"]),
    "work-born": _dom(tags=["work-birth"]),
    "work-lead": _dom(tags=["work-managed", "work-lead", "work-lead-p01"]),
    "work-member": _dom(tags=["work-managed", "work-proj-p01"]),
    "work-held": _dom(tags=["work-managed", "work-proj-p01", "work-quarantine", "mcp-held"]),
    "work-gw": _dom(tags=["work-use"]),
    "work-dvm": _dom(tags=["work-managed", "mcp-ai"], dvmt=True),
    "work-born-blocked-dvm": _dom(tags=["work-birth", "work-blocked", "mcp-held"], dvmt=True),
    "work-adopt-held-dvm": _dom(tags=["work-adopt", "work-quarantine", "mcp-held"], dvmt=True),
    # 1.x badges 2.0 no longer routes on: they must open nothing now.
    "ai-tpl-open": _dom("TemplateVM", tags=[AI, G, "qmcp-open", "qmcp-open-fw"]),
}
# Every slot's block, one fixture set each (s-pNN-*), so each B and A6 line is pinned.
for _s in SLOTS:
    FLEET[f"s-{_s}-w1"] = _dom(tags=[AI, f"qmcp-proj-{_s}"])
    FLEET[f"s-{_s}-w2"] = _dom(tags=[AI, f"qmcp-proj-{_s}"])
    FLEET[f"s-{_s}-dump"] = _dom(tags=["ai-dump", f"qmcp-dump-{_s}", "mcp-ai"])
    if _s != "p00":
        FLEET[f"s-{_s}-lead"] = _dom(tags=[AI, "qmcp-lead", f"qmcp-lead-{_s}"])
        FLEET[f"s-{_s}-model"] = _dom(tags=[AI, G, f"qmcp-model-{_s}"])
FLEET["sink-model-p01"] = _dom(tags=["ai-dump", "qmcp-dump-p01", "qmcp-model-p01"])
# For the rulebook matrix (_rulebook_cases).
FLEET.update({
    "ai-work2": _dom(tags=[AI]),
    # Its default disposable template is the operator's.
    "ai-work-dd": _dom(tags=[AI], dd="default-dvm"),
    "ai-dvm-g": _dom(tags=[AI, G, "mcp-ai"], dvmt=True),
    # A guarded router: guarded, whatever else it is.
    "ai-gw": _dom(tags=[AI, G]),
    # Taken out of AI space by hand, its default disposable template left as it
    # was: the operator's, or AI space's.
    "ai-revoked": _dom(dd="default-dvm"),
    "ai-revoked-aidd": _dom(dd="ai-dvm"),
    # A drop box in no slot.
    "ai-sink": _dom(tags=["ai-dump"]),
    "w-p01-g": _dom(tags=[AI, G, "qmcp-proj-p01"]),
    # A model qube shared by p01 and p02; model badges where the check fails on
    # them: un-guarded, outside AI space, on another slot's lead.
    "model-shared": _dom(tags=[AI, G, "qmcp-model-p01", "qmcp-model-p02"]),
    "model-p01-open": _dom(tags=[AI, "qmcp-model-p01"]),
    "model-p01-outside": _dom(tags=["qmcp-model-p01"]),
    "lead-p03-model-p01": _dom(tags=[AI, "qmcp-lead", "qmcp-lead-p03", "qmcp-model-p01"]),
    # A blocked lead and member, started by hand; a held lead.
    "lead-p06-blocked": _dom(tags=[AI, "qmcp-lead", "qmcp-lead-p06", "qmcp-blocked", "mcp-held"]),
    "w-p06-blocked": _dom(tags=[AI, "qmcp-proj-p06", "qmcp-blocked", "mcp-held"]),
    "lead-p08-held": _dom(tags=[AI, "qmcp-lead", "qmcp-lead-p08", "qmcp-quarantine", "mcp-held"]),
})
IN_SCOPE = ["ai-work", "ai-born", "ai-adopted", "ai-tpl-g", "ai-dvm", "lead-p01", "w-p01-a"]
HELD_OR_BLOCKED = ["w-p01-held", "w-p01-blocked"]
# "no-such-qube" reaches qrexec as @default: it stands for a name that does not exist.
OUTSIDE = ["personal", "debian-13", "sys-net", HUB, "sink-p01", "no-such-qube"]
# As qubesd's system info has it: each qube also under "uuid:<its uuid>".
SYSINFO = {"domains": {**{k: dict(v, name=k) for k, v in FLEET.items()},
                       **{f"uuid:{v['uuid']}": dict(v, name=k) for k, v in FLEET.items()}}}


#: The same fleet with slot and model badges wrongly put on the management
#: qubes and on another instance's held qube, and this instance's two
#: management qubes missing mcp-mgmt (a step of the install left out): A9 keeps
#: every one closed to the slot and model lines.
STRAY = ["qmcp-proj-p01", "qmcp-model-p01"]
BADGED_FLEET = {k: dict(v, tags=list(v["tags"])) for k, v in FLEET.items()}
for _q in ("qmcp-mgmt", "qmcp-mgmt-tpl"):
    BADGED_FLEET[_q]["tags"] = list(STRAY)
for _q in ("qmcp-mgmt-work", "qmcp-mgmt-tpl-work", "work-held"):
    BADGED_FLEET[_q]["tags"] += STRAY
# Sources outside AI space still wearing a slot's badges: a lead and a member
# whose ai-managed came off (qmcp-birth and mcp-ai left), and a lead badge with
# no qmcp-lead beside it.
BADGED_SOURCES = {
    "stray-lead-p01": ["qmcp-birth", "mcp-ai", "qmcp-lead", "qmcp-lead-p01"],
    "stray-member-p01": ["mcp-ai", "qmcp-proj-p01"],
    "stray-leadbadge-p01": ["qmcp-lead-p01"],
    "ai-leadbadge-p01": ["ai-managed", "qmcp-lead-p01"],
}
for _q, _tags in BADGED_SOURCES.items():
    BADGED_FLEET[_q] = _dom(tags=_tags)
BADGED_SYSINFO = {"domains": {
    **{k: dict(v, name=k) for k, v in BADGED_FLEET.items()},
    **{f"uuid:{v['uuid']}": dict(v, name=k) for k, v in BADGED_FLEET.items()}}}


#: A9 as the design has it: no command, copy or TCP connection from any qube,
#: and no firewall call from AI space or a qube wearing qmcp-lead, into a
#: management qube (by tag, and this instance's two by name) or a held one.
A9_TARGETS = ("@tag:mcp-mgmt", MGMT, "qmcp-mgmt-tpl", "@tag:mcp-held")
A9_LINES = tuple(
    [f"{s} * @anyvm {t} deny" for s in ("qubes.VMShell", "qubes.Filecopy", "qubes.ConnectTCP")
     for t in A9_TARGETS]
    + [f"{s} * {src} {t} deny"
       for s in ("admin.vm.firewall.Get", "admin.vm.firewall.Set", "admin.vm.firewall.Reload")
       for src in ("@tag:ai-managed", "@tag:qmcp-lead") for t in A9_TARGETS])


def _badged_cases():
    """(label, service, source, target, expected) on BADGED_SYSINFO: a lead and
    a member of p01 against qubes wearing p01's badges that the slot and model
    lines must not open."""
    c = []
    fw = ("admin.vm.firewall.Get", "admin.vm.firewall.Set", "admin.vm.firewall.Reload")
    for tgt in ("qmcp-mgmt", "qmcp-mgmt-tpl", "qmcp-mgmt-work", "qmcp-mgmt-tpl-work", "work-held"):
        for svc in ("qubes.VMShell", "qubes.Filecopy", "qubes.ConnectTCP+11434") + fw:
            c.append(("A9 a stray badge opens nothing", svc, "lead-p01", tgt, "deny"))
            c.append(("A9 a stray badge opens nothing, from a lead out of AI space", svc,
                      "stray-lead-p01", tgt, "deny"))
        for src in ("w-p01-a", "stray-member-p01"):
            c.append(("A9 a stray badge opens nothing", "qubes.Filecopy", src, tgt, "deny"))
        for svc in ("qubes.VMShell", "qubes.Filecopy", "qubes.ConnectTCP+11434"):
            c.append(("A9 a stray badge opens nothing, from a bare lead badge", svc,
                      "stray-leadbadge-p01", tgt, "deny"))
        for svc in fw:
            c.append(("A9 a stray badge opens no firewall, from a lead badge in AI space", svc,
                      "ai-leadbadge-p01", tgt, "deny"))
    return c


def _uuid(name):
    return "uuid:" + FLEET[name]["uuid"]


def _permissive_text() -> str:
    """A careless later file that allows nearly everything: our denies, and
    every refusal the design rests on, must hold in front of it."""
    lines = ["# test-only: a careless file numbered after ours"]
    for m in ADMIN_METHODS + ["policy.Get", "policy.EvalSimple", "policy.Replace"]:
        lines.append(f"{m} * @anyvm @anyvm allow target=dom0")
        lines.append(f"{m} * @anyvm @adminvm allow target=dom0")
    lines += ["* * @anyvm @adminvm allow", "* * @anyvm @anyvm allow"]
    return "\n".join(lines) + "\n"


#: Every rule of Whonix's 80-whonix.policy (qubes-core-admin-addon-whonix 4.3.7, read
#: on a Qubes 4.3.2 dom0), loaded unless the baseline has its own.
WHONIX = """\
sdwdate-gui.Connect      *   @tag:sdwdate-gui-client @tag:sdwdate-gui-server allow  autostart=no notify=no
sdwdate-gui.ConnectCheck *   @tag:sdwdate-gui-client @tag:sdwdate-gui-server allow  autostart=no notify=no
sdwdate-gui.Connect      *   @anyvm                  @anyvm                  deny
sdwdate-gui.ConnectCheck *   @anyvm                  @anyvm                  deny
sdwdate.Connect      *   @tag:sdwdate-gui-client @tag:sdwdate-gui-server allow  autostart=no notify=no
sdwdate.ConnectCheck *   @tag:sdwdate-gui-client @tag:sdwdate-gui-server allow  autostart=no notify=no
sdwdate.Connect      *   @anyvm                  @anyvm                  deny
sdwdate.ConnectCheck *   @anyvm                  @anyvm                  deny
whonix.SdwdateStatus +         @tag:anon-gateway @tag:anon-vm      allow  autostart=no notify=no
whonix.SdwdateStatus +         @tag:anon-gateway @default          deny   notify=no
whonix.SdwdateStatus +         @anyvm            @anyvm            deny
whonix.NewStatus     *         @tag:anon-vm      @tag:anon-gateway allow  autostart=no
whonix.NewStatus     *         @anyvm            @anyvm            deny
whonix.GatewayCommand +restart @tag:anon-gateway @tag:anon-vm      allow  autostart=no
whonix.GatewayCommand +stop    @tag:anon-gateway @tag:anon-vm      allow  autostart=no
whonix.GatewayCommand +showlog @tag:anon-gateway @tag:anon-vm      allow  autostart=no
whonix.GatewayCommand *        @anyvm            @anyvm            deny
qubes.OpenInVM        *        @tag:anon-vm      @dispvm           ask    default_target=@dispvm
qubes.OpenInVM        *        @tag:anon-vm      @tag:anon-vm      ask
qubes.OpenInVM        *        @tag:anon-vm      @default          ask
qubes.OpenInVM        *        @tag:anon-vm      @anyvm            deny
qubes.OpenURL         *        @tag:anon-vm      @dispvm           ask    default_target=@dispvm
qubes.OpenURL         *        @tag:anon-vm      @tag:anon-vm      ask
qubes.OpenURL         *        @tag:anon-vm      @default          ask
qubes.OpenURL         *        @tag:anon-vm      @anyvm            deny
qubes.StartApp        *        @tag:anon-vm      @dispvm           ask    default_target=@dispvm
qubes.StartApp        *        @tag:anon-vm      @tag:anon-vm      ask
qubes.StartApp        *        @tag:anon-vm      @default          ask
qubes.StartApp        *        @tag:anon-vm      @anyvm            deny
"""


def _load(extra: dict[str, str] | None = None) -> FilePolicy:
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="qmcp-policy-"))
    try:
        shutil.copytree(UPSTREAM, tmp, dirs_exist_ok=True, symlinks=True)
        (tmp / "README.md").unlink(missing_ok=True)
        (tmp / OURS.name).unlink(missing_ok=True)
        shutil.copy(OURS, tmp / OURS.name)
        # Run as instance N (tests/instance_run.py, QMCP_INSTANCE): N's file
        # beside the default one, as a host with both has them.
        n = os.environ.get("QMCP_INSTANCE")
        if n:
            (tmp / f"30-qmcp-{n}.policy").write_text(instance.render(OURS.read_text(), n))
        if not (tmp / "80-whonix.policy").exists():
            (tmp / "80-whonix.policy").write_text(WHONIX)
        for name, text in (extra or {}).items():
            (tmp / name).write_text(text)
        return FilePolicy(policy_path=tmp)
    finally:
        shutil.rmtree(tmp)


def _decide(policy, service, source, target, rules=None, sysinfo=None):
    """(outcome, rule). `service` may carry its argument: `admin.vm.property.Set+netvm`;
    a trailing `+` alone is the empty argument. `rules` overrides policy.rules;
    `sysinfo` the fleet (BADGED_SYSINFO)."""
    service, plus, argument = service.partition("+")
    # A request qrexec would refuse to form is an "error", never a deny: a case
    # written wrong must fail, not pass as a refusal.
    try:
        req = Request(service, f"+{argument}", source, target, system_info=sysinfo or SYSINFO)
    except (AccessDenied, RequestError) as exc:
        return f"error {type(exc).__name__}", None
    for rule in (policy.rules if rules is None else rules):
        if rule.is_match(req):
            break
    else:
        return "deny", None
    act = type(rule.action).__name__.lower()
    if act == "deny" and not rule.action.notify:
        act += " notify=no"
    if act == "allow":
        for key in ("user", "target"):
            val = getattr(rule.action, key, None)
            if val:
                act += f" {key}={val}"
    return act, rule


def _cases():
    c = []
    add = lambda *a: c.append(a)  # noqa: E731  (label, service, source, target, expected)
    allow_d0 = "allow target=dom0"
    # --- M1 reads: scope and the gateways the use tag enrolls, held and
    # blocked qubes included; never a TemplateVM that wears the use tag
    for m in READS:
        svc = m + ("+" if m == "admin.Events" else "")
        # The by-name badge reads any request can drive: refused with no
        # notice (measured on the box: one notice per call).
        quiet = m in ("admin.vm.tag.Get", "admin.vm.tag.List")
        for t in IN_SCOPE + HELD_OR_BLOCKED + ["gw-use", "gw-sa-use", "ai-tpl", "born-tpl",
                                              "adopt-tpl"]:
            add("mgmt reads in scope or a use gateway", svc, MGMT, t, allow_d0)
        for t in OUTSIDE + ["tpl-use"]:
            add("mgmt reads outside", svc, MGMT, t, "deny notify=no" if quiet else "deny")
    add("mgmt lists on dom0", "admin.vm.List", MGMT, "@adminvm", allow_d0)
    add("mgmt events on dom0, empty argument", "admin.Events+", MGMT, "@adminvm", allow_d0)
    add("mgmt events on dom0, an argument", "admin.Events+x", MGMT, "@adminvm", "deny")
    for m in ("admin.property.Get+default_netvm", "admin.property.GetAll", "admin.pool.List",
              "admin.pool.UsageDetails", "admin.pool.volume.List", "admin.label.Create",
              "admin.backup.Execute", "admin.vm.Console"):
        add("mgmt global reads and writes", m, MGMT, "@adminvm", "deny")
    # --- M2 writes: scope only, held and blocked included (hold, release, kill)
    for m in WRITES:
        for t in IN_SCOPE + HELD_OR_BLOCKED:
            add("mgmt writes in scope", m, MGMT, t, allow_d0)
        for t in ["gw-use", "tpl-use"] + OUTSIDE:
            add("mgmt writes outside scope", m, MGMT, t, "deny")
    # --- volume copies: written only into a qube being born, read only from AI space,
    # never a guarded qube's private volume; qubesd judges each call against its own volume
    for vol in ("root", "private"):
        for t in ("ai-born", "born-tpl", "born-p01", "born-blocked-dvm"):
            add("mgmt copies into a qube being born", f"admin.vm.volume.CloneTo+{vol}", MGMT, t,
                allow_d0)
        for t in (["ai-work", "ai-adopted", "ai-tpl-g", "ai-dvm", "lead-p01", "w-p01-a", "ai-tpl",
                   "ai-sa", "lead-p15", "adopt-tpl"] + HELD_OR_BLOCKED + ["gw-use", "tpl-use"]
                  + OUTSIDE):
            add("mgmt overwrites no finished qube's volume", f"admin.vm.volume.CloneTo+{vol}",
                MGMT, t, "deny")
        for t in ("ai-work", "ai-dvm", "lead-p01", "w-p01-a", "ai-tpl", "ai-sa") + tuple(HELD_OR_BLOCKED):
            add("mgmt copies from AI space", f"admin.vm.volume.CloneFrom+{vol}", MGMT, t, allow_d0)
        for t in ("ai-born", "ai-adopted", "born-tpl", "adopt-tpl", "gw-use", "tpl-use", *OUTSIDE):
            add("mgmt copies from no qube outside AI space", f"admin.vm.volume.CloneFrom+{vol}",
                MGMT, t, "deny")
    add("mgmt copies a guarded template's root", "admin.vm.volume.CloneFrom+root", MGMT,
        "ai-tpl-g", allow_d0)
    add("mgmt copies no guarded qube's private volume", "admin.vm.volume.CloneFrom+private", MGMT,
        "ai-tpl-g", "deny")
    # Accepted (residual 4): the policy cannot keep a guarded standalone's
    # root apart from a guarded template's, which a standalone spawn copies.
    add("mgmt copies a guarded standalone's root (accepted)", "admin.vm.volume.CloneFrom+root",
        MGMT, "ai-sa-g", allow_d0)
    add("mgmt copies no guarded qube's private volume", "admin.vm.volume.CloneFrom+private", MGMT,
        "ai-sa-g", "deny")
    # Still being born: a lead the stamp has badged and the last step has not
    # finished may still be filled.
    add("mgmt copies into a qube being born", "admin.vm.volume.CloneTo+private", MGMT,
        "lead-mid", allow_d0)
    add("mgmt sets no tag-created-vm-with", "admin.vm.feature.Set+tag-created-vm-with", MGMT,
        "ai-work", "deny")
    add("mgmt sets no tag-created-vm-with", "admin.vm.feature.Set+tag-created-vm-with", MGMT,
        "ai-adopted", "deny")
    for p in PROPS:
        for t in IN_SCOPE:
            add("mgmt sets a named property", f"admin.vm.property.Set+{p}", MGMT, t, allow_d0)
        add("mgmt sets a property outside", f"admin.vm.property.Set+{p}", MGMT, "gw-use", "deny")
    for p in NEVER_PROPS:
        add("mgmt never sets", f"admin.vm.property.Set+{p}", MGMT, "ai-work", "deny")
    add("mgmt resets nothing", "admin.vm.property.Reset+netvm", MGMT, "ai-work", "deny")
    for m in CREATES:
        add("mgmt creates", m + "+debian-13", MGMT, "@adminvm", allow_d0)
    # No named DispVM: its argument would be any disposable template, the
    # operator's too. A disposable is CreateDisposable on an in-scope template.
    for m in ("admin.vm.Create.DispVM", "admin.vm.CreateInPool.DispVM"):
        add("mgmt makes no named DispVM", m + "+default-dvm", MGMT, "@adminvm", "deny")
        add("mgmt makes no named DispVM", m + "+ai-dvm", MGMT, "@adminvm", "deny")
    add("mgmt makes a disposable from its own template", "admin.vm.CreateDisposable", MGMT,
        "ai-dvm", allow_d0)
    add("mgmt makes no disposable from the operator's template", "admin.vm.CreateDisposable",
        MGMT, "default-dvm", "deny")
    add("mgmt makes no disposable from its own default", "admin.vm.CreateDisposable",
        MGMT, "@adminvm", "deny")
    # A DispVM's template is never switched (a halted one could be pointed at
    # the operator's disposable template).
    add("mgmt switches no DispVM's template", "admin.vm.property.Set+template", MGMT, "ai-disp",
        "deny")
    add("mgmt keeps a disposable", "admin.vm.property.Set+auto_cleanup", MGMT, "ai-disp", allow_d0)
    # --- Whonix's update tag only on a TemplateVM, where its addon puts it
    for tgt in ("ai-tpl-g", "ai-tpl", "born-tpl", "adopt-tpl"):
        add("mgmt puts whonix-updatevm on a template", "admin.vm.tag.Set+whonix-updatevm",
            MGMT, tgt, allow_d0)
    for tgt in ("ai-work", "ai-dvm", "ai-sa", "ai-disp", "ai-remote", "ai-born", "ai-adopted",
                "lead-p01"):
        add("mgmt puts whonix-updatevm on no other class", "admin.vm.tag.Set+whonix-updatevm",
            MGMT, tgt, "deny")
    add("mgmt puts whonix-updatevm on nothing outside", "admin.vm.tag.Set+whonix-updatevm",
        MGMT, "debian-13", "deny")
    # --- never the whonix-gw feature (a gateway stays outside); whonix-ws is a copy's
    for m in ("admin.vm.feature.Set+whonix-gw", "admin.vm.feature.Remove+whonix-gw"):
        for tgt in ("ai-work", "ai-tpl-g", "ai-born", "ai-adopted"):
            add("mgmt never makes a Whonix gateway", m, MGMT, tgt, "deny")
    add("mgmt copies the whonix-ws feature", "admin.vm.feature.Set+whonix-ws", MGMT, "ai-work",
        allow_d0)
    # --- a qube being born or adopted gets no stock @dispvm
    for src in ("born-dd", "adopt-dd", "ex-ai-dd"):
        for svc in ("qubes.VMShell", "qubes.OpenInVM", "qubes.Filecopy"):
            add("no stock disposable from a birth, an adopt, or a qube that left scope with "
                "mcp-ai", svc, src, "@dispvm", "deny")
    # --- Whonix's gateway side never runs in AI space
    for gw in ("ai-anon-gw", "born-anon-gw", "adopt-anon-gw", "ex-ai-gw", "ai-gw-nomarker"):
        for svc in ("whonix.GatewayCommand+stop", "whonix.GatewayCommand+restart",
                    "whonix.GatewayCommand+showlog", "whonix.SdwdateStatus+"):
            add("an AI gateway commands no Whonix qube", svc, gw, "anon-wk", "deny")
        for svc in ("whonix.NewStatus", "sdwdate-gui.Connect", "sdwdate-gui.ConnectCheck",
                    "sdwdate.Connect", "sdwdate.ConnectCheck"):
            add("no Whonix qube reaches an AI gateway", svc, "anon-wk", gw, "deny")
    # Stock Whonix stands: the operator's gateway and an AI workstation.
    add("stock: the operator's gateway stops its workstation", "whonix.GatewayCommand+stop",
        "sys-whonix", "anon-wk", "allow")
    add("stock: the operator's gateway commands an AI workstation",
        "whonix.GatewayCommand+restart", "sys-whonix", "ai-anon-wk", "allow")
    add("stock: an AI workstation reports to the gateway", "whonix.NewStatus", "ai-anon-wk",
        "sys-whonix", "allow")
    add("stock: an AI workstation's clock widget", "sdwdate-gui.Connect", "ai-anon-wk",
        "sys-whonix", "allow")
    for q in ("ai-work", "ai-born", "ai-adopted"):
        add("mgmt reads a copy's denied devices", "admin.vm.device.denied.List", MGMT, q,
            "allow target=dom0")
        add("mgmt adds a denied device", "admin.vm.device.denied.Add", MGMT, q, "allow target=dom0")
        add("mgmt never lifts a denied device", "admin.vm.device.denied.Remove", MGMT, q, "deny")
        add("mgmt never sets the denied list", "admin.vm.property.Set+devices_denied", MGMT, q,
            "deny")
    for q in ("gw-use", "tpl-use", "personal"):
        add("mgmt adds no denied device outside scope", "admin.vm.device.denied.Add", MGMT, q,
            "deny")
    # A use qube's list is readable through property.Get, as any of its properties.
    add("mgmt lists no denied devices outside scope", "admin.vm.device.denied.List", MGMT,
        "personal", "deny")
    # The operator's dump sink: no dialog-free disposable from a 2.0 sink (A1),
    # Qubes' dialog for a named one; a 1.x sink keeps stock's.
    for svc in ("qubes.OpenInVM", "qubes.OpenURL"):
        add("a 2.0 sink opens in no unnamed disposable", svc, "sink2-p01", "@dispvm", "deny")
        add("stock: a 2.0 sink asks for a named disposable", svc, "sink2-p01", "@dispvm:default-dvm",
            "ask")
    # The first rule a 1.x sink's bare @dispvm meets; it has no default_dispvm,
    # so qrexec refuses it as it resolves (fleet.py _make_sink).
    add("stock: a 1.x sink's first rule for a bare disposable", "qubes.OpenInVM", "sink-p01",
        "@dispvm", "allow")
    # A Whonix sink: Whonix denies every named disposable to anon-vm, A1 the bare one.
    add("a Whonix 2.0 sink: no bare disposable", "qubes.OpenInVM", "sink-wx", "@dispvm", "deny")
    add("stock: a Whonix sink gets no named disposable", "qubes.OpenInVM", "sink-wx",
        "@dispvm:default-dvm", "deny")
    add("stock: a Whonix sink asks for a Whonix qube", "qubes.OpenInVM", "sink-wx", "anon-wk", "ask")
    for t in ("@dispvm:ai-dvm", "@dispvm:adopt-held-dvm"):
        add("a sink opens in no AI or held disposable template", "qubes.OpenInVM", "sink2-p01", t,
            "deny")
    for q in ("w-p01-held", "w-p01-blocked"):
        add("mgmt keeps a held qube's denied devices", "admin.vm.device.denied.Add", MGMT, q,
            "allow target=dom0")
        add("mgmt reads a held qube's notes", "admin.vm.notes.Get", MGMT, q, "allow target=dom0")
    add("mgmt never resets the denied list", "admin.vm.property.Reset+devices_denied", MGMT,
        "ai-work", "deny")
    add("mgmt writes no dom0 notes", "admin.vm.notes.Set", MGMT, "@adminvm", "deny")
    # A copy's notes come from a source in scope; an operator's gateway's or
    # template's notes are not qmcp-mgmt's to read.
    for q in ("ai-work", "ai-born", "ai-adopted"):
        add("mgmt reads notes in scope", "admin.vm.notes.Get", MGMT, q, "allow target=dom0")
    for q in ("gw-use", "tpl-use", "personal"):
        add("mgmt reads no notes outside scope", "admin.vm.notes.Get", MGMT, q, "deny")
        add("mgmt writes no notes outside scope", "admin.vm.notes.Set", MGMT, q, "deny")
    add("stock: the gateway's clock status to an AI workstation", "whonix.SdwdateStatus+",
        "sys-whonix", "ai-anon-wk", "allow")
    for svc in ("sdwdate.Connect", "sdwdate.ConnectCheck", "sdwdate-gui.ConnectCheck"):
        add("stock: an AI workstation's clock", svc, "ai-anon-wk", "sys-whonix", "allow")
    # An AI Whonix workstation opens and starts things only where Whonix lets
    # it, and never in a disposable (A1).
    for svc in ("qubes.OpenInVM", "qubes.OpenURL"):
        add("stock: an AI anon-vm opens nothing in an ordinary qube", svc, "ai-anon-wk", "personal",
            "deny")
    add("stock: an AI anon-vm starts no app in an ordinary qube", "qubes.StartApp", "ai-anon-wk",
        "personal", "deny")
    for svc in ("qubes.OpenInVM", "qubes.OpenURL", "qubes.StartApp"):
        add("an AI anon-vm opens nothing in a disposable", svc, "ai-anon-wk", "@dispvm", "deny")
    for svc in ("qubes.OpenInVM", "qubes.OpenURL"):
        add("stock: an AI anon-vm asks to open in a Whonix qube", svc, "ai-anon-wk", "anon-wk", "ask")
        add("stock: an AI anon-vm asks to open where the operator picks", svc, "ai-anon-wk",
            "@default", "ask")
    # --- tag.Set names every tag qmcp-mgmt puts on, nothing else
    for t in SET_TAGS:
        if t == "whonix-updatevm":
            continue
        for tgt in ("ai-work", "ai-born", "ai-adopted"):
            if t == "ai-dump" and tgt != "ai-born":
                # A drop box is only ever a new qube: no hybrid of AI space.
                add("mgmt makes no hybrid sink", f"admin.vm.tag.Set+{t}", MGMT, tgt, "deny")
                continue
            add("mgmt puts on its own tag", f"admin.vm.tag.Set+{t}", MGMT, tgt, allow_d0)
        add("mgmt puts no tag outside", f"admin.vm.tag.Set+{t}", MGMT, "personal", "deny")
    for t in NEVER_TAGS:
        for tgt in ("ai-work", "ai-born", "ai-adopted"):
            add("mgmt never puts on", f"admin.vm.tag.Set+{t}", MGMT, tgt, "deny")
    for t in REMOVE_TAGS:
        for tgt in ("ai-work", "ai-born", "ai-adopted"):
            add("mgmt takes its own tag off", f"admin.vm.tag.Remove+{t}", MGMT, tgt, allow_d0)
        add("mgmt takes no tag off outside", f"admin.vm.tag.Remove+{t}", MGMT, "personal", "deny")
    for t in NEVER_REMOVE:
        for tgt in ("ai-work", "ai-born", "ai-adopted"):
            add("mgmt never takes off", f"admin.vm.tag.Remove+{t}", MGMT, tgt, "deny")
    # --- no volume of the operator's is copied, a template given the use tag included
    for t in ("tpl-use", "debian-13", "gw-use", "gw-sa-use", "dvm-use", "remote-use"):
        for vol in ("root", "private"):
            add("mgmt copies no volume outside scope", f"admin.vm.volume.CloneFrom+{vol}", MGMT,
                t, "deny")
    add("mgmt makes no disposable of the operator's", "admin.vm.CreateDisposable", MGMT,
        "default-dvm", "deny")
    add("mgmt creates no AdminVM", "admin.vm.Create.AdminVM", MGMT, "@adminvm", "deny")
    add("mgmt volume import", "admin.vm.volume.Import", MGMT, "ai-work", "deny")
    add("mgmt volume revert", "admin.vm.volume.Revert", MGMT, "ai-work", "deny")
    # --- no device right but the add-only deny list
    for cls in ("usb", "pci", "block", "mic"):
        for verb in ("Attach", "Assign", "Available"):
            add("mgmt attaches no device", f"admin.vm.device.{cls}.{verb}", MGMT, "ai-work", "deny")
    # --- M3 the policy API
    add("mgmt reads its own file", "policy.Get+30-qmcp", MGMT, "@adminvm", allow_d0)
    add("mgmt reads no other file", "policy.Get+30-user", MGMT, "@adminvm", "deny")
    add("mgmt lists no files", "policy.List", MGMT, "@adminvm", "deny")
    add("mgmt writes no policy", "policy.Replace+30-qmcp", MGMT, "@adminvm", "deny")
    add("mgmt asks live answers", "policy.EvalSimple+qubes.Filecopy", MGMT, "@adminvm", allow_d0)
    for src in ("ai-work", "lead-p01", HUB):
        for tgt in ("@adminvm", "@default", "personal"):
            add("no one else asks live answers", "policy.EvalSimple+qubes.Filecopy", src, tgt, "deny")
    # --- M4 its own boot, clock and notifications
    for s in MGMT_BOOT:
        add("mgmt boot service", s, MGMT, "@adminvm", "allow")
    add("mgmt notifies through @default", "qubes.Notifications", MGMT, "@default", allow_d0)
    add("mgmt: no dom0 session wait", "qubes.WaitForSession", MGMT, "@adminvm", "deny")
    # custom-persist is set from dom0 on qmcp-mgmt; qmcp-mgmt cannot clear it,
    # nor tag itself into its own scope to reach its features.
    # The custom-persist.<x> features name the paths it keeps (QubesDB /persist/).
    for m in ("admin.vm.feature.Set+service.custom-persist",
              "admin.vm.feature.Remove+service.custom-persist",
              "admin.vm.feature.Set+custom-persist.home",
              "admin.vm.feature.Remove+custom-persist.home",
              "admin.vm.tag.Set+ai-managed", "admin.vm.tag.Set+qmcp-birth",
              "admin.vm.tag.Set+qmcp-adopt"):
        for tgt in (MGMT, MGMT + "-tpl"):
            add("mgmt cannot reach its own persistence", m, MGMT, tgt, "deny")
    add("mgmt clock through @default", "qubes.GetDate", MGMT, "@default", allow_d0)
    add("mgmt icon updater", "qubes.WindowIconUpdater", MGMT, "@adminvm", "deny notify=no")
    # --- qmcp-mgmt runs nothing in any qube: no qubes.VMShell, whatever the target
    for t in sorted(set(FLEET) - {MGMT}) + ["@default", "@dispvm", "@adminvm"]:
        add("mgmt runs no shell anywhere", "qubes.VMShell", MGMT, t, "deny")
    # --- M5 catch-alls
    for svc in ("qubes.Filecopy", "qubes.OpenInVM", "qubes.ClipboardPaste", "qubes.ConnectTCP",
                "qubes.SomethingNew"):
        for t in ("ai-work", "personal", HUB, "@default", "@dispvm"):
            add("mgmt reaches nothing else", svc, MGMT, t, "deny")
    add("mgmt calls nothing else on dom0", "qubes.SomethingNew", MGMT, "@adminvm", "deny")
    # A missing name becomes @default, which @anyvm matches: no notice either.
    for m in ("admin.vm.tag.Get+ai-managed", "admin.vm.tag.List"):
        add("mgmt by-name badge read of a missing name", m, MGMT, "no-such-qube",
            "deny notify=no")
    # Every other refused call of qmcp-mgmt's keeps the notice.
    for m in ("admin.vm.property.Get+netvm", "admin.vm.feature.Get+x", "admin.vm.Kill"):
        add("mgmt other refusals keep the notice", m, MGMT, "personal", "deny")
    add("mgmt dom0 refusal keeps the notice", "admin.vm.tag.Get+x", MGMT, "@adminvm", "deny")
    add("mgmt no updates proxy", "qubes.UpdatesProxy", MGMT, "@default", "deny")
    # --- C and E1: the services move to qmcp-mgmt, by name
    for w in WRAPPERS:
        add("hub calls the service on qmcp-mgmt", w, HUB, MGMT, "allow")
        add("hub no longer calls it on dom0", w, HUB, "@adminvm", "deny")
        exp = "allow" if w in LEAD_WRAPPERS else "deny"
        add("lead calls its services on qmcp-mgmt", w, "lead-p01", MGMT, exp)
        add("lead no longer calls them on dom0", w, "lead-p01", "@adminvm", "deny")
        for src in ("ai-work", "w-p01-a", "w-p01-held", "w-p01-blocked", "sink-p01",
                    "personal", "sys-net"):
            add("no one else calls a service", w, src, MGMT, "deny")
    # --- N: nothing else reaches qmcp-mgmt, dialogs included
    for svc in INTO_MGMT:
        for src in (HUB, "lead-p01", "ai-work", "w-p01-a", "sink-p01", "personal",
                    "sys-net", "gw-use", "tpl-use"):
            add("nothing reaches qmcp-mgmt", svc, src, MGMT, "deny")
            add("nothing reaches its template", svc, src, "qmcp-mgmt-tpl", "deny")
    # --- 1.x lines 2.0 drops open nothing now
    add("an open badge opens nothing", "qubes.VMShell", HUB, "ai-tpl-open", "deny")
    add("an open badge opens nothing: a copy takes the dialog", "qubes.Filecopy", HUB, "ai-tpl-open", "ask")
    add("an open-fw badge opens nothing", "admin.vm.firewall.Set", HUB, "ai-tpl-open", "deny")
    add("no window relay: the hub reaches no guarded qube through qmcp-mgmt", "qmcp.WindowRun",
        HUB, MGMT, "deny")
    # --- unchanged anchors, so a careless reorder shows here too
    add("hub exec managed", "qubes.VMShell", HUB, "ai-work", "allow user=root")
    add("hub exec guarded", "qubes.VMShell", HUB, "ai-tpl-g", "deny")
    add("hub exec held", "qubes.VMShell", HUB, "w-p01-held", "deny")
    add("hub exec blocked", "qubes.VMShell", HUB, "w-p01-blocked", "deny")
    add("hub exec birth-only qube", "qubes.VMShell", HUB, "ai-born", "deny")
    add("AI into the hub: a copy takes your dialog", "qubes.Filecopy", "ai-work", HUB, "ask")
    add("AI into the hub: an open takes your dialog", "qubes.OpenInVM", "ai-work", HUB, "ask")
    add("AI into the hub: a URL takes your dialog", "qubes.OpenURL", "ai-work", HUB, "ask")
    add("AI into the hub: no exec", "qubes.VMShell", "ai-work", HUB, "deny")
    # Your own paste from an AI qube into the hub: the GUI daemon allows "ask"
    # on Ctrl+Shift+V only; any other caller gets the dialog.
    add("AI into the hub: your paste", "qubes.ClipboardPaste", "ai-work", HUB, "ask")
    add("AI into the hub: a guarded qube's paste", "qubes.ClipboardPaste", "ai-tpl-g", HUB, "ask")
    for src in ("w-p01-held", "w-p01-blocked"):
        add("AI into the hub: no paste from a held or blocked qube", "qubes.ClipboardPaste", src, HUB, "deny")
        add("AI into the hub: no copy from a held or blocked qube", "qubes.Filecopy", src, HUB, "deny")
    add("AI into the hub: copy-from-hub stays refused", "qubes.ClipboardCopy", "ai-work", HUB, "deny")
    # Outside the slots every dialog service answers as stock Qubes does: the
    # hub, a lead, a guarded qube, and a drop box back into AI space all take the
    # operator's dialog. Whonix's anonymous workstations keep Whonix's refusal
    # to open or start anything outside anonymous qubes.
    for tgt in (HUB, "lead-p01", "ai-tpl-g"):
        for svc in DIALOG:
            add("dialog as stock Qubes", svc, "ai-work", tgt, "ask")
        for svc in ("qubes.OpenInVM", "qubes.OpenURL", "qubes.StartApp"):
            add("Whonix: an anonymous workstation opens nothing there", svc, "ai-anon-wk", tgt, "deny")
    for svc in DIALOG:
        add("dialog as stock Qubes: a drop box back into AI space", svc, "sink-p01", "w-p01-a", "ask")
    for svc in ("qubes.OpenInVM", "qubes.OpenURL", "qubes.StartApp"):
        add("Whonix: an anonymous drop box opens nothing in AI space", svc, "sink-wx", "ai-work", "deny")
    for svc in ("qubes.StartApp", "qubes.GetImageRGBA"):
        add("G the hub starts an app or reads an icon by dialog", svc, HUB, "personal", "ask")
    for svc in ("qubes.VMShell", "qubes.ConnectTCP"):
        for tgt in (HUB, "lead-p01", "ai-tpl-g"):
            add("no dialog, no reach", svc, "ai-work", tgt, "deny")
    add("AI Admin API on dom0", "admin.vm.List", "ai-work", "@adminvm", "deny")
    add("AI tag write", "admin.vm.tag.Set", "lead-p01", "w-p01-a", "deny")
    add("lead exec member", "qubes.VMShell", "lead-p01", "w-p01-a", "allow user=root")
    add("AI copy across", "qubes.Filecopy", "ai-work", "personal", "ask")
    # The main 1.x denies, each above an allow that would otherwise decide.
    for m in ("admin.vm.firewall.Set", "admin.vm.firewall.Reload"):
        add("A8 hub writes no lead firewall", m, HUB, "lead-p01", "deny")
    add("A8 hub reads a lead firewall", "admin.vm.firewall.Get", HUB, "lead-p01", "allow target=@adminvm")
    for src in ("w-p01-held", "w-p01-blocked"):
        for tgt in ("w-p01-a", "sink-p01"):
            add("A0 a held or blocked member copies nowhere", "qubes.Filecopy", src, tgt, "deny")
        add("A0 no notice", "qubes.Notifications", src, "@default", "deny notify=no")
        add("A0 no notice", "qubes.GetDate", src, "@default", "deny notify=no")
    add("A0 nothing reaches a held member", "qubes.Filecopy", "w-p01-a", "w-p01-held", "deny")
    add("A0 its lead reaches no held member", "qubes.VMShell", "lead-p01", "w-p01-held", "deny")
    for svc in ("qubes.Filecopy", "qubes.OpenInVM"):
        add("A7 AI into a guarded qube takes the dialog", svc, "ai-work", "ai-tpl-g", "ask")
    add("A7 hub firewall on no guarded qube", "admin.vm.firewall.Reload", HUB, "ai-tpl-g", "deny")
    add("A4 a worker reaches its lead by dialog", "qubes.Filecopy", "w-p01-a", "lead-p01", "ask")
    add("A4 AI reaches a lead by dialog", "qubes.OpenInVM", "ai-work", "lead-p01", "ask")
    add("A4 AI runs nothing in a lead", "qubes.VMShell", "w-p01-a", "lead-p01", "deny")
    add("A5 a sink reaches back by dialog", "qubes.Filecopy", "sink-p01", "w-p01-a", "ask")
    add("A5 a sink runs nothing in AI space", "qubes.VMShell", "sink-p01", "w-p01-a", "deny")
    # --- a dump sink in sight: read and stripped of its badge; never removed,
    # started or run in; opening a file or URL in it takes the dialog
    for src in ("w-p01-a", "lead-p01", "ai-work", HUB):
        for svc in ("qubes.OpenInVM", "qubes.OpenURL"):
            add(f"upstream: {src} opens in a sink by dialog", svc, src, "sink3-p01", "ask")
    for t in ("sink3-p01", "sink-hybrid"):
        add("mgmt removes no sink", "admin.vm.Remove", MGMT, t, "deny")
        add("mgmt strips no ai-dump", "admin.vm.tag.Remove+ai-dump", MGMT, t, "deny")
        add("mgmt runs nothing in a sink", "qubes.VMShell", MGMT, t, "deny")
    # Nothing else qmcp-mgmt holds on its scope reaches a sink either: no
    # badge that lets AI in, no template, boot, volume or disposable route.
    for t in ("sink3-p01", "sink-hybrid", "sink-member"):
        for call in ("admin.vm.tag.Set+ai-managed", "admin.vm.tag.Set+qmcp-proj-p01",
                     "admin.vm.tag.Set+qmcp-lead-p01", "admin.vm.property.Set+template",
                     "admin.vm.property.Set+template_for_dispvms", "admin.vm.Start",
                     "admin.vm.Kill", "admin.vm.feature.Set+boot-mode.active",
                     "admin.vm.feature.Set+boot-mode.kernelopts.x", "admin.vm.volume.CloneTo+private",
                     "admin.vm.volume.CloneFrom+private", "admin.vm.volume.Resize+private",
                     "admin.vm.CreateDisposable", "admin.vm.firewall.Set", "qubes.VMShell",
                     "admin.vm.notes.Set"):
            add("mgmt writes nothing on a sink", call, MGMT, t, "deny")
        for who, svc in ((HUB, "qubes.VMShell"), (HUB, "admin.vm.firewall.Set"),
                         ("lead-p01", "qubes.VMShell"), ("lead-p01", "admin.vm.firewall.Set"),
                         ("lead-p01", "admin.vm.firewall.Reload")):
            add("nothing runs in or writes a sink", svc, who, t, "deny")
    add("mgmt reads a sink in sight", "admin.vm.property.Get+netvm", MGMT, "sink3-p01", allow_d0)
    add("mgmt reads a sink in sight", "admin.vm.tag.List", MGMT, "sink3-p01", allow_d0)
    add("mgmt strips a sink's slot badge", "admin.vm.tag.Remove+qmcp-dump-p01", MGMT, "sink3-p01",
        allow_d0)
    add("mgmt lets a sink go", "admin.vm.tag.Remove+qmcp-birth", MGMT, "sink3-p01", allow_d0)
    add("a member dumps into its sink", "qubes.Filecopy", "w-p01-a", "sink3-p01", "allow")
    add("A6 a member connects to no sink", "qubes.ConnectTCP", "w-p01-a", "sink-p01", "deny")
    add("A5 a sink connects to nothing", "qubes.ConnectTCP", "sink-p01", "w-p01-a", "deny")
    for tgt in ("@dispvm", "@dispvm:ai-dvm"):
        add("A1 AI makes no disposable", "qubes.VMShell", "ai-work", tgt, "deny")
        add("A1 AI opens in no disposable", "qubes.OpenInVM", "ai-work", tgt, "deny")
    add("A2 AI runs nothing in another qube", "qubes.VMShell", "ai-work", "personal", "deny")
    add("upstream: AI starts an app by dialog", "qubes.StartApp", "ai-work", "personal", "ask")
    add("B lead firewall on its member", "admin.vm.firewall.Set", "lead-p01", "w-p01-a",
        "allow target=@adminvm")
    add("B member copies to its slot", "qubes.Filecopy", "w-p01-a", "w-p01-b", "allow")
    add("B member copies to its sink", "qubes.Filecopy", "w-p01-a", "sink-p01", "allow")
    add("B no slot crosses", "qubes.Filecopy", "w-p01-a", "w-p02-a", "ask")
    add("B p00 copies to p00", "qubes.Filecopy", "w-p00-a", "w-p00-b", "allow")
    add("B p15 copies to p15", "qubes.Filecopy", "w-p15-a", "w-p15-b", "allow")
    add("B p15 lead exec its member", "qubes.VMShell", "lead-p15", "w-p15-a", "allow user=root")
    add("B p15 lead exec another slot", "qubes.VMShell", "lead-p15", "w-p01-a", "deny")
    # uuid: targets decide as the names do.
    for svc in ("qubes.Filecopy", "qubes.OpenInVM"):
        add("uuid: nothing reaches qmcp-mgmt", svc, "ai-work", _uuid(MGMT), "deny")
        add("uuid: nothing reaches its template", svc, HUB, _uuid("qmcp-mgmt-tpl"), "deny")
        add("uuid: AI into the hub", svc, "ai-work", _uuid(HUB),
            "ask" if svc in DIALOG else "deny")
        add("uuid: nothing reaches a held qube", svc, "w-p01-a", _uuid("w-p01-held"), "deny")
    add("uuid: hub calls its service", "qmcp.ListAIManagedQubes", HUB, _uuid(MGMT), "allow")
    add("uuid: hub exec managed", "qubes.VMShell", HUB, _uuid("ai-work"), "allow user=root")
    add("uuid: hub exec guarded", "qubes.VMShell", HUB, _uuid("ai-tpl-g"), "deny")
    # Pinned residuals: each changes only with a decision.
    add("residual: an AI template's updates go to the stock proxy", "qubes.UpdatesProxy",
        "ai-tpl", "@default", "allow target=sys-net")
    add("residual: a slot badge without ai-managed is still routed",
        "qubes.VMShell", "lead-p01", "born-p01", "allow user=root")
    add("residual: a slot badge out of scope is still routed",
        "qubes.VMShell", "lead-p01", "only-p01", "allow user=root")
    # A0: a held or blocked disposable template outside AI space yet (birth,
    # adopt) gives no disposable to anyone, its own instance's AI and hub included.
    for dvm in ("born-blocked-dvm", "adopt-held-dvm"):
        for src in ("w-p01-a", HUB, "personal"):
            for svc in ("qubes.Filecopy", "qubes.OpenInVM", "qubes.OpenURL"):
                add("A0: a held template gives no disposable", svc, src, "@dispvm:" + dvm, "deny")
    add("A0: a held template gives no disposable", "qubes.OpenURL", "pers-dd", "@dispvm", "deny")
    # A held template without mcp-held (as 1.x left it): A0 alone refuses its own
    # instance's AI and hub, since N's mcp-held lines do not match it.
    for src in ("w-p01-a", "ai-work", HUB):
        for svc in ("qubes.Filecopy", "qubes.OpenInVM"):
            for dvm in ("bare-held-dvm", "bare-blocked-dvm"):
                add("A0: a held template gives no disposable", svc, src, "@dispvm:" + dvm, "deny")
    add("residual: a slot badge out of scope is still routed",
        "qubes.Filecopy", "w-p01-a", "only-p01", "allow")
    # Hard denies carried over unchanged, pinned here by themselves.
    for q in HELD_OR_BLOCKED:
        for svc in ("qubes.FeaturesRequest", "qubes.NotifyTools", "qubes.SyncAppMenus"):
            add("A0: a held or blocked qube reaches no dom0 boot service", svc, q, "@adminvm",
                "deny")
    for svc in ("qubes.VMShell", "qubes.VMRootShell", "qubes.VMExec", "qubes.VMExecGUI"):
        add("A2: no exec out of AI space", svc, "ai-work", "personal", "deny")
    for m in ADMIN_METHODS:
        add("D3: AI space calls no Admin API method on a qube", m, "ai-work", "personal", "deny")
    for i, s in enumerate(SLOTS):
        other = SLOTS[i % 15 + 1] if s != "p01" else "p02"
        w1, w2, dump = f"s-{s}-w1", f"s-{s}-w2", f"s-{s}-dump"
        add("B: members copy among themselves", "qubes.Filecopy", w1, w2, "allow")
        add("B: members copy into their sink", "qubes.Filecopy", w1, dump, "allow")
        add("F: another slot's sink only through the dialog", "qubes.Filecopy", w1,
            f"s-{other}-dump", "ask")
        if s == "p00":
            continue
        lead = f"s-{s}-lead"
        add("B: a lead runs commands in its members", "qubes.VMShell", lead, w1, "allow user=root")
        add("B: a lead runs nothing in another slot", "qubes.VMShell", lead, f"s-{other}-w1",
            "deny")
        for m in ("admin.vm.firewall.Get", "admin.vm.firewall.Set", "admin.vm.firewall.Reload"):
            add("B: a lead's members' firewall", m, lead, w1, "allow target=@adminvm")
            add("B: no other slot's firewall", m, lead, f"s-{other}-w1", "deny")
        add("B: a lead copies into its members", "qubes.Filecopy", lead, w1, "allow")
        add("A6: a lead reaches its model", "qubes.ConnectTCP+11434", lead, f"s-{s}-model", "allow")
        add("A6: no other slot's model", "qubes.ConnectTCP+11434", lead, f"s-{other}-model", "deny")
    # D: what AI space may and may not send dom0 and other qubes.
    for svc in ("qubes.FeaturesRequest", "qubes.NotifyTools", "qubes.NotifyUpdates",
                "qubes.SyncAppMenus", "qubes.GetRandomizedTime"):
        add("D2: an AI qube's boot services", svc, "ai-work", "@adminvm", "allow")
        add("G: the hub's boot services", svc, HUB, "@adminvm", "allow")
    add("D2: an AI qube's window icon, no notice", "qubes.WindowIconUpdater", "ai-work",
        "@adminvm", "deny notify=no")
    for q in HELD_OR_BLOCKED:
        add("A0: a held or blocked window icon, no notice", "qubes.WindowIconUpdater", q,
            "@adminvm", "deny notify=no")
    add("D2: notifications through @default", "qubes.Notifications", "ai-work", "@default",
        "allow target=dom0")
    add("D2: no notification to another qube", "qubes.Notifications", "ai-work", "personal",
        "deny")
    for m in ("policy.List", "policy.include.List", "policy.Get", "policy.include.Get",
              "policy.GetFiles", "policy.Replace", "policy.include.Replace", "policy.Remove",
              "policy.include.Remove", "policy.RegisterArgument", "policy.UnregisterArgument",
              "policy.EvalSimulate", "policy.EvalGUI"):
        add("D3: AI space calls no policy API", m, "ai-work", "personal", "deny")
    add("upstream: a window image from another qube by dialog", "qubes.GetImageRGBA", "ai-work",
        "personal", "ask")
    add("D1: no shell from AI space into a qube still being born", "qubes.VMShell", "ai-work",
        "ai-born", "deny")
    add("A5: no TCP into a sink", "qubes.ConnectTCP+22", "ai-work", "sink-p01", "deny")
    add("A5: a model badge on a sink opens no TCP", "qubes.ConnectTCP+11434", "s-p01-lead",
        "sink-model-p01", "deny")
    # E and G: the hub.
    for m in ("admin.vm.firewall.Set", "admin.vm.firewall.Reload"):
        add("E: the hub writes AI firewalls", m, HUB, "ai-work", "allow target=@adminvm")
    for svc in ("qubes.GetDate", "qubes.Notifications"):
        add("G: the hub's clock and notices", svc, HUB, "@default", "allow target=dom0")
    add("G: the hub's own dom0 clock", "qubes.GetDate", HUB, "@adminvm", "allow")
    # No stock rule grants these to dom0, and nothing calls them there (a week of
    # a box's policy journal and restarts under 2.1.0; dom0 has no GetImageRGBA handler).
    for svc in ("qubes.GetImageRGBA", "qubes.WaitForSession"):
        add("G: no dom0 image or session wait for the hub", svc, HUB, "@adminvm", "deny")
    add("G: the hub's window icon, no notice", "qubes.WindowIconUpdater", HUB, "@adminvm",
        "deny notify=no")
    for svc in ("qubes.Filecopy", "qubes.OpenInVM", "qubes.OpenURL", "qubes.ClipboardCopy",
                "qubes.ClipboardPaste"):
        add("G: the hub's dialogs", svc, HUB, "personal", "ask")
    for m in ("admin.vm.device.usb.Attach", "admin.vm.device.usb.Detach"):
        add("G: the hub asks for a USB device", m, HUB, HUB, "ask")
    add("G: the hub asks for the USB list", "admin.vm.device.usb.Available", HUB, "@adminvm",
        "ask")
    add("G: the hub's USB proxy", "qubes.USB", HUB, "sys-usb", "ask")
    return c


CASES = _cases()

WRAPPERS_TO_DOM0 = WRAPPERS
EXEC_FAMILY = ["qubes.VMShell", "qubes.VMRootShell", "qubes.VMExec", "qubes.VMExecGUI"]
BOOT_SERVICES = ["qubes.FeaturesRequest", "qubes.NotifyTools", "qubes.NotifyUpdates",
                 "qubes.SyncAppMenus", "qubes.GetRandomizedTime"]
HUB_SYSTEM = ["qubes.GetDate", "qubes.SyncAppMenus", "qubes.NotifyTools", "qubes.NotifyUpdates",
              "qubes.FeaturesRequest", "qubes.GetRandomizedTime"]
POLICY_API = ["policy.List", "policy.include.List", "policy.Get", "policy.include.Get",
              "policy.GetFiles", "policy.Replace", "policy.include.Replace", "policy.Remove",
              "policy.include.Remove", "policy.RegisterArgument", "policy.UnregisterArgument",
              "policy.EvalSimulate", "policy.EvalGUI"]
CHILD_TO_HUB = ["qubes.OpenInVM", "qubes.OpenURL", "qubes.StartApp", "qubes.ClipboardPaste",
                "qubes.GetImageRGBA", "qubes.Filecopy", "qubes.ConnectTCP", "qubes.SomethingNew"]
LEAD_TO_MEMBER = [("qubes.VMShell", "allow user=root"),
                  ("admin.vm.firewall.Get", "allow target=@adminvm"),
                  ("admin.vm.firewall.Set", "allow target=@adminvm"),
                  ("admin.vm.firewall.Reload", "allow target=@adminvm"),
                  ("qubes.Filecopy", "allow")]


def _rulebook_cases():
    """What the hub, the leads, the members, the drop boxes and the rest of AI
    space may do, written from the design and not from the file: the hard
    denies (A), the slots (B), the leads' services (C), AI space's limits (D),
    the hub (E, G, H) and the copy dialog (F).

    Each case is (label, service, source, target, stock, careless): the answer
    beside upstream's own files, and beside a careless file that allows nearly
    everything. The two differ only where this file decides nothing and leaves
    the answer to upstream (marked "upstream" or "residual")."""
    c = []

    def add(label, svc, src, tgt, stock, careless=None):
        # Outside the slots a dialog service answers as stock Qubes does: the
        # hard denies on the hub, leads, drop boxes and guarded qubes (A3, A4,
        # A5, A7) became the dialog. Held, blocked, qmcp-mgmt and the bare
        # @dispvm stay refused, and keep labels of their own.
        if (svc in DIALOG and stock == "deny" and careless is None
                and label.startswith(("A3 ", "A4 ", "A5 ", "A7 "))
                and not tgt.startswith("@dispvm")):
            stock = "ask"
        c.append((label, svc, src, tgt, stock, stock if careless is None else careless))

    fw_get = "allow target=@adminvm"
    root = "allow user=root"
    # --- the hub operates managed qubes, templates and disposable templates included
    for tgt in ("ai-work", "ai-tpl", "ai-dvm"):
        add("E2 hub exec managed", "qubes.VMShell", HUB, tgt, root)
    for svc in ("admin.vm.firewall.Get", "admin.vm.firewall.Set", "admin.vm.firewall.Reload"):
        add("E2 hub firewall managed", svc, HUB, "ai-work", fw_get)
    # --- guarded qubes: read and referenced, never written
    for tgt in ("ai-tpl-g", "ai-dvm-g", "ai-gw"):
        add("A7 hub exec guarded", "qubes.VMShell", HUB, tgt, "deny")
        add("A7 hub fw-set guarded", "admin.vm.firewall.Set", HUB, tgt, "deny")
        add("A7 hub fw-reload guarded", "admin.vm.firewall.Reload", HUB, tgt, "deny")
        add("E2 hub fw-get guarded", "admin.vm.firewall.Get", HUB, tgt, fw_get)
        add("A7 hub filecopy guarded by dialog", "qubes.Filecopy", HUB, tgt, "ask")
        add("A7 ai filecopy guarded by dialog", "qubes.Filecopy", "ai-work", tgt, "ask")
        add("A7 ai exec guarded", "qubes.VMShell", "ai-work", tgt, "deny")
        add("A7 ai open-in guarded by dialog", "qubes.OpenInVM", "ai-work", tgt, "ask")
        add("A7 ai open-url guarded by dialog", "qubes.OpenURL", "ai-work", tgt, "ask")
    # The four Filecopy request shapes: a named qube in scope it may not reach,
    # a made-up name and @default, the last two alike.
    add("A7 hub filecopy named guarded by dialog", "qubes.Filecopy", HUB, "ai-tpl-g", "ask")
    add("G hub filecopy made-up name", "qubes.Filecopy", HUB, "no-such-qube", "ask")
    add("G hub filecopy @default", "qubes.Filecopy", HUB, "@default", "ask")
    # --- a lead's firewall is the operator's: the hub reads it and never writes it
    for tgt in ("lead-p01", "lead-p15"):
        add("A8 hub fw-set lead", "admin.vm.firewall.Set", HUB, tgt, "deny")
        add("A8 hub fw-reload lead", "admin.vm.firewall.Reload", HUB, tgt, "deny")
        add("E2 hub fw-get lead", "admin.vm.firewall.Get", HUB, tgt, fw_get)
        add("E2 hub exec lead", "qubes.VMShell", HUB, tgt, root)
    # ... and a lead writes neither its own nor another lead's (it is no member)
    for svc in ("admin.vm.firewall.Set", "admin.vm.firewall.Reload"):
        add("A4 lead fw-write itself", svc, "lead-p01", "lead-p01", "deny")
        add("A4 lead fw-write another lead", svc, "lead-p01", "s-p02-lead", "deny")
    # --- the hub never reaches outside AI space, nor itself
    for tgt in ("personal", "sys-net", "debian-13", HUB):
        add("H hub exec outside", "qubes.VMShell", HUB, tgt, "deny")
        add("H hub fw-set outside", "admin.vm.firewall.Set", HUB, tgt, "deny")
    # --- hub -> dom0: its own boot services and nothing else
    for svc in HUB_SYSTEM:
        add("G hub system service", svc, HUB, "dom0", "allow")
    add("G hub clock sync", "qubes.GetDate", HUB, "@default", "allow target=dom0")
    add("G hub usb available", "admin.vm.device.usb.Available", HUB, "dom0", "ask")
    add("G hub usb attach self", "admin.vm.device.usb.Attach", HUB, HUB, "ask")
    add("G hub usb detach self", "admin.vm.device.usb.Detach", HUB, HUB, "ask")
    add("G hub usb data", "qubes.USB", HUB, "sys-usb", "ask")
    for m in ADMIN_METHODS:
        if m != "admin.vm.device.usb.Available":
            add("H hub admin -> dom0", m, HUB, "dom0", "deny")
        if not m.startswith("admin.vm.firewall."):
            add("H hub admin -> AI space", m, HUB, "ai-work", "deny")
    for m in POLICY_API:
        add("H hub policy API", m, HUB, "dom0", "deny")
    add("H hub unknown dom0 service", "qubes.SomethingNew", HUB, "dom0", "deny")
    for svc in WRAPPERS_TO_DOM0:
        add("H hub calls no qmcp service on dom0", svc, HUB, "dom0", "deny")
    # --- the hub's own dialogs
    for svc in ("qubes.Filecopy", "qubes.OpenInVM", "qubes.OpenURL",
                "qubes.ClipboardCopy", "qubes.ClipboardPaste"):
        add("G hub dialog", svc, HUB, "personal", "ask")
    add("H hub raw disposable exec", "qubes.VMShell", HUB, "@dispvm", "deny")
    add("A1 hub disposable of an AI template", "qubes.OpenInVM", HUB, "@dispvm:ai-dvm", "deny")

    # --- A0: nothing reaches a blocked qube, and one started by hand reaches nothing
    for svc, lead_out in (("qubes.VMShell", root),
                          ("admin.vm.firewall.Set", fw_get), ("qubes.Filecopy", "allow")):
        add("B lead into its member (control)", svc, "lead-p01", "w-p01-a", lead_out)
        add("A0 lead into its blocked member", svc, "lead-p01", "w-p01-blocked", "deny")
        add("A0 hub into a blocked member", svc, HUB, "w-p01-blocked", "deny")
    add("A0 member copy into a blocked member", "qubes.Filecopy", "w-p01-a", "w-p01-blocked",
        "deny")
    add("A0 hub reads no blocked qube's firewall", "admin.vm.firewall.Get", HUB,
        "w-p01-blocked", "deny")
    add("A0 hub exec into a blocked lead", "qubes.VMShell", HUB, "lead-p06-blocked", "deny")
    for tgt in (MGMT, "dom0"):
        add("A0 a blocked lead calls no qmcp service", "qmcp.ListAIManagedQubes",
            "lead-p06-blocked", tgt, "deny")
    add("A0 a blocked lead runs nothing in its member", "qubes.VMShell",
        "lead-p06-blocked", "s-p06-w1", "deny")
    add("A0 a blocked lead reaches no model qube", "qubes.ConnectTCP+11434", "lead-p06-blocked",
        "s-p06-model", "deny")
    add("A0 a blocked member copies nothing into its slot", "qubes.Filecopy", "w-p06-blocked",
        "s-p06-w1", "deny")
    add("A0 a blocked member's clock request, no notice", "qubes.GetDate", "w-p06-blocked",
        "@default", "deny notify=no")
    # --- A0: a held qube is refused both ways, by any service
    for svc in ("qubes.VMShell", "admin.vm.firewall.Set", "qubes.Filecopy"):
        add("A0 lead into its held member", svc, "lead-p01", "w-p01-held", "deny")
        add("A0 hub into a held member", svc, HUB, "w-p01-held", "deny")
        add("A0 a held lead into its member", svc, "lead-p08-held", "s-p08-w1", "deny")
    add("B a lead into its member (control)", "qubes.VMShell", "s-p08-lead", "s-p08-w1",
        root)
    add("A0 member copy into a held member", "qubes.Filecopy", "w-p01-a", "w-p01-held", "deny")
    for tgt in (MGMT, "dom0"):
        add("A0 a held lead calls no qmcp service", "qmcp.ListAIManagedQubes", "lead-p08-held",
            tgt, "deny")
        add("A0 a held lead creates nothing", "qmcp.SpawnAIManagedQube", "lead-p08-held", tgt,
            "deny")
    add("A0 a held member copies nothing into its slot", "qubes.Filecopy", "w-p01-held",
        "w-p01-a", "deny")
    add("A0 a held member copies nothing into its sink", "qubes.Filecopy", "w-p01-held",
        "sink-p01", "deny")
    add("A0 a held member's clock request, no notice", "qubes.GetDate", "w-p01-held",
        "@default", "deny notify=no")
    # --- F: copies across projects get the dialog, which reveals no names
    for src in ("w-p00-a", "w-p01-a", "lead-p01", "s-p06-w1"):
        add("F copy to a made-up name", "qubes.Filecopy", src, "no-such-qube", "ask")
        add("F copy to @default", "qubes.Filecopy", src, "@default", "ask")
        add("F copy to another project's member", "qubes.Filecopy", src, "w-p02-a", "ask")
    for svc in ("qubes.OpenURL", "qubes.OpenInVM"):
        add("upstream: a member's open dialog stays", svc, "s-p05-w1", "personal", "ask", "allow")

    # --- D2: AI space -> dom0, boot services only
    for svc in BOOT_SERVICES:
        add("D2 AI boot service", svc, "ai-work", "dom0", "allow")
    for m in ADMIN_METHODS:
        add("D2 AI admin -> dom0", m, "ai-work", "dom0", "deny")
        add("D3 AI admin -> AI space", m, "ai-work", "ai-work2", "deny")
        add("D3 AI admin -> outside", m, "ai-tpl", "personal", "deny")
    for m in POLICY_API:
        add("D2 AI policy API", m, "ai-work", "dom0", "deny")
        add("D3 AI policy API via @default", m, "ai-work", "@default", "deny")
    # Desktop notifications go to dom0 through @default and to no qube; a
    # blocked or held qube's are refused with no notice.
    for src in ("ai-work", "lead-p01", "w-p01-a", "ai-tpl-g", "ai-gw", HUB):
        add("D2/G desktop notification", "qubes.Notifications", src, "@default",
            "allow target=dom0")
    for src in ("ai-work", "lead-p01"):
        for tgt in ("ai-work2", "personal", "dom0"):
            add("D2 notification addressed to a qube", "qubes.Notifications", src, tgt, "deny")
    for src in ("w-p01-blocked", "lead-p06-blocked", "w-p01-held", "lead-p08-held"):
        for tgt in ("@default", "personal"):
            add("A0 a blocked or held qube's notification, no notice", "qubes.Notifications",
                src, tgt, "deny notify=no")
        add("A0 a blocked or held qube's notification to dom0", "qubes.Notifications", src,
            "dom0", "deny")
    for src in ("ai-work", "lead-p01", "w-p01-a", "ai-tpl-g", "ai-gw", HUB,
                "w-p01-blocked", "lead-p06-blocked", "w-p01-held", "lead-p08-held"):
        add("window icon to dom0, no notice", "qubes.WindowIconUpdater", src, "dom0",
            "deny notify=no")
    add("D3 AI admin via @default", "admin.vm.List", "ai-work", "@default", "deny")
    add("upstream: AI unknown service via @default", "qubes.SomethingNew", "ai-work",
        "@default", "deny", "allow")
    for svc in WRAPPERS_TO_DOM0:
        add("D2 AI calls no qmcp service on dom0", svc, "ai-work", "dom0", "deny")
    add("D2 AI unknown dom0 service", "qubes.SomethingNew", "ai-work", "dom0", "deny")
    # --- D1: AI space runs no shell in any qube
    add("D1 AI exec in AI", "qubes.VMShell", "ai-work", "ai-work2", "deny")

    # --- A1, A2: disposables and exec
    for svc in EXEC_FAMILY + ["qubes.OpenInVM", "qubes.OpenURL", "qubes.StartApp"]:
        add("A1 AI bare disposable", svc, "ai-work-dd", "@dispvm", "deny")
        add("A1 AI disposable of an AI template", svc, "ai-work", "@dispvm:ai-dvm", "deny")
        add("A1 AI disposable of a guarded AI template", svc, "ai-work", "@dispvm:ai-dvm-g",
            "deny")
        add("A1 operator's disposable of an AI template", svc, "personal", "@dispvm:ai-dvm",
            "deny")
        add("A1 revoked qube, its default an AI template", svc, "ai-revoked-aidd", "@dispvm",
            "deny")
    for svc in EXEC_FAMILY:
        add("A2 AI exec in a named operator template", svc, "ai-work", "@dispvm:default-dvm",
            "deny")
        add("A2 AI exec in a named qube", svc, "ai-work", "personal", "deny")
    add("upstream: AI opens in a named operator template by dialog", "qubes.OpenInVM", "ai-work",
        "@dispvm:default-dvm", "ask", "allow")
    add("residual: a revoked qube keeps its operator default", "qubes.OpenInVM", "ai-revoked",
        "@dispvm", "allow")
    # --- D5: an app started or an image read elsewhere takes the dialog, as in stock Qubes
    for svc in ("qubes.StartApp", "qubes.GetImageRGBA"):
        for src in ("ai-work", "w-p01-a", "lead-p01"):
            for tgt in ("personal", "@default", "no-such-qube"):
                add("upstream: AI starts or reads into another qube by dialog", svc, src, tgt, "ask",
                    "allow")
            add("A1 AI starts no app in a bare disposable", svc, src, "@dispvm", "deny")
    for svc in ("qubes.OpenInVM", "qubes.OpenURL"):
        add("upstream: AI opens in a named operator qube by dialog", svc, "ai-work", "personal", "ask",
            "allow")
    # --- A3: AI never reaches the hub
    for svc in CHILD_TO_HUB:
        a3 = "ask" if svc in DIALOG else "deny"
        add("A3 child -> hub", svc, "ai-work", HUB, a3)
        add("A3 template -> hub", svc, "ai-tpl", HUB, a3)
    # --- F and A5: copies out of AI space get the dialog; a drop box reaches back into nothing
    for tgt in ("ai-work2", "ai-tpl", "ai-sink", "personal", "no-such-qube", "@default"):
        add("F AI filecopy asks", "qubes.Filecopy", "ai-work", tgt, "ask")
    add("A5 drop box back into AI space by dialog", "qubes.Filecopy", "ai-sink", "ai-work", "ask")
    add("A5 drop box opens into AI space by dialog", "qubes.OpenInVM", "ai-sink", "ai-work", "ask")
    add("upstream: the operator drains a drop box", "qubes.Filecopy", "ai-sink", "personal",
        "ask", "allow")
    # --- upstream behaviour this file leaves alone
    add("upstream: AI clock sync", "qubes.GetDate", "ai-work", "@default", "allow target=dom0",
        "allow")
    add("upstream: an AppVM gets no update proxy", "qubes.UpdatesProxy", "ai-work", "@default",
        "deny", "allow")
    add("upstream: an operator qube untouched", "qubes.OpenInVM", "personal", "@dispvm", "allow")

    # --- B: every slot's own lines
    for s in SLOTS:
        w1, w2, dump = f"s-{s}-w1", f"s-{s}-w2", f"s-{s}-dump"
        add(f"B {s} member copies to member", "qubes.Filecopy", w2, w1, "allow")
        add(f"A5 {s} sink cannot copy back", "qubes.Filecopy", dump, w1, "deny")
        if s == "p00":
            continue
        lead = f"s-{s}-lead"
        for svc, want in LEAD_TO_MEMBER:
            add(f"B {s} lead -> member", svc, lead, w1, want)
        add(f"F {s} lead copies to its sink: dialog", "qubes.Filecopy", lead, dump, "ask")
        add(f"A4 {s} worker reaches its lead", "qubes.Filecopy", w1, lead, "deny")
        add(f"A4 {s} worker drives its lead", "qubes.VMShell", w1, lead, "deny")
        for svc in LEAD_WRAPPERS:
            add(f"C {s} lead -> its service", svc, lead, MGMT, "allow")
    # --- nothing crosses a slot
    for svc, _ in LEAD_TO_MEMBER[:4]:
        add("B lead -> another project's member", svc, "lead-p01", "w-p02-a", "deny")
        add("B lead -> the hub's p00 qube", svc, "lead-p01", "w-p00-a", "deny")
        add("A7 lead -> a guarded member", svc, "lead-p01", "w-p01-g", "deny")
    add("F lead copy into another project: dialog", "qubes.Filecopy", "lead-p01", "w-p02-a", "ask")
    add("F member copy into another project's sink: dialog", "qubes.Filecopy", "w-p01-a",
        "s-p02-dump", "ask")
    add("F member copy into p00: dialog", "qubes.Filecopy", "w-p01-a", "w-p00-a", "ask")
    add("F p00 copy into a project: dialog", "qubes.Filecopy", "w-p00-a", "w-p01-a", "ask")
    add("A7 a guarded member is still guarded", "qubes.Filecopy", "w-p01-a", "w-p01-g", "deny")
    for svc in CHILD_TO_HUB:
        add("A4 worker -> another lead", svc, "w-p01-a", "s-p02-lead", "deny")
        add("A4 lead -> another lead", svc, "lead-p01", "s-p02-lead", "deny")
        add("A5 sink -> its lead", svc, "sink-p01", "lead-p01", "deny")
        add("A3 lead -> the hub", svc, "lead-p01", HUB,
            "ask" if svc in DIALOG else "deny")
    for svc in sorted(HUB_ONLY):
        add("C a lead calls no hub-only service", svc, "lead-p01", MGMT, "deny")
    for svc in WRAPPERS:
        add("N worker -> a qmcp service", svc, "w-p01-a", MGMT, "deny")
        add("N p00 qube -> a qmcp service", svc, "w-p00-a", MGMT, "deny")
    add("D2 lead admin.vm.List", "admin.vm.List", "lead-p01", "dom0", "deny")
    add("D3 lead tags its member", "admin.vm.tag.Set", "lead-p01", "w-p01-a", "deny")
    add("D3 lead property.Set on its member", "admin.vm.property.Set", "lead-p01", "w-p01-a",
        "deny")
    add("A2 lead VMRootShell into its member", "qubes.VMRootShell", "lead-p01", "w-p01-a", "deny")
    add("A1 lead raw @dispvm", "qubes.VMShell", "lead-p01", "@dispvm", "deny")
    add("D2 lead policy.Replace", "policy.Replace", "lead-p01", "dom0", "deny")
    add("D1 worker drives exec in a peer", "qubes.VMShell", "w-p01-a", "w-p01-b", "deny")
    add("D1 p00 qube drives exec in a peer", "qubes.VMShell", "w-p00-a", "w-p00-b", "deny")
    # --- the hub operates every project, never a drop box
    add("E2 hub exec in a lead", "qubes.VMShell", HUB, "lead-p01", root)
    add("E2 hub exec in a worker", "qubes.VMShell", HUB, "w-p01-a", root)
    add("G hub copies into a sink: dialog", "qubes.Filecopy", HUB, "sink-p01", "ask")
    add("A5 hub exec in a sink", "qubes.VMShell", HUB, "sink-p01", "deny")

    # --- A6: a lead reaches its own slot's model qube on 11434, nothing else does
    add("A6 lead -> its model qube, another port", "qubes.ConnectTCP+22", "lead-p01",
        "s-p01-model", "deny")
    add("A7 lead -> its model qube, any other service", "qubes.Filecopy", "lead-p01",
        "s-p01-model", "deny")
    add("A7 worker -> its slot's model qube", "qubes.ConnectTCP+11434", "w-p01-a",
        "s-p01-model", "deny")
    add("A7 p00 qube -> a model qube", "qubes.ConnectTCP+11434", "w-p00-a", "s-p01-model",
        "deny")
    add("H hub -> a model qube", "qubes.ConnectTCP+11434", HUB, "s-p01-model", "deny")
    add("A7 hub exec in a model qube", "qubes.VMShell", HUB, "s-p01-model", "deny")
    add("D4 lead -> @default on 11434", "qubes.ConnectTCP+11434", "lead-p01", "@default", "deny")
    add("A6 shared model qube, first slot", "qubes.ConnectTCP+11434", "lead-p01",
        "model-shared", "allow")
    add("A6 shared model qube, second slot", "qubes.ConnectTCP+11434", "s-p02-lead",
        "model-shared", "allow")
    add("A7 shared model qube, a slot it does not serve", "qubes.ConnectTCP+11434",
        "s-p03-lead", "model-shared", "deny")
    # A model badge where the check fails on it: the order still stops these...
    add("A4 model badge on another lead", "qubes.ConnectTCP+11434", "lead-p01",
        "lead-p03-model-p01", "deny")
    # ... and cannot stop these (the check warns on the first, fails on the second).
    add("residual: an un-guarded model qube is still reached", "qubes.ConnectTCP+11434",
        "lead-p01", "model-p01-open", "allow")
    add("residual: a model badge outside AI space is still reached", "qubes.ConnectTCP+11434",
        "lead-p01", "model-p01-outside", "allow")
    # --- A0 and N for a service A9 does not cover, or a source outside AI space
    add("A0 no qube copies into a blocked qube", "qubes.Filecopy", "personal", "w-p01-blocked",
        "deny")
    add("A0 no qube copies into a held qube", "qubes.Filecopy", "personal", "w-p01-held", "deny")
    add("A0 no qube opens a file in a blocked qube", "qubes.OpenInVM", "personal",
        "w-p01-blocked", "deny")
    add("A0 no qube opens a file in a held qube", "qubes.OpenInVM", "personal", "w-p01-held",
        "deny")
    add("N AI space opens nothing in a management qube", "qubes.OpenInVM", "ai-work",
        "qmcp-mgmt-work", "deny")
    add("N AI space opens nothing in a held qube", "qubes.OpenInVM", "ai-work", "work-held",
        "deny")
    # --- D4: every other TCP connection from AI space is refused
    for src, tgt in (("ai-work", "ai-work2"), ("ai-work", "personal"), ("w-p01-a", "w-p01-b"),
                     ("lead-p01", "w-p01-a"), ("ai-work", "@default")):
        add("D4 AI connect-tcp", "qubes.ConnectTCP+22", src, tgt, "deny")
    return c


RULEBOOK = _rulebook_cases()


WHONIX_DENIES = (
    {f"{s} * @tag:{t} @anyvm deny" for s in ("whonix.GatewayCommand", "whonix.SdwdateStatus")
     for t in ("ai-managed", "qmcp-birth", "qmcp-adopt", "mcp-ai")}
    | {f"{s} * @anyvm @tag:{t} deny" for s in ("whonix.NewStatus", "sdwdate-gui.Connect",
                                              "sdwdate-gui.ConnectCheck", "sdwdate.Connect",
                                              "sdwdate.ConnectCheck")
       for t in ("ai-managed", "qmcp-birth", "qmcp-adopt", "mcp-ai")})


#: What this file decided for the in-qube command and copy services that
#: qubes.VMShell replaced, frozen before the change (see its header).
EXEC_BEFORE = HERE / "data" / "exec-decisions-before-vmshell.txt"
_EXEC_CODE = {"allow user=root": "A", "deny": "d", "deny notify=no": "n"}


def _rule_lines(path: pathlib.Path) -> list[str]:
    return [" ".join(l.split()) for l in path.read_text().splitlines()
            if l.strip() and not l.lstrip().startswith("#")]


class PolicyV2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.stock = _load()
        cls.careless = _load({"31-careless.policy": _permissive_text()})

    def _run(self, policy):
        bad = []
        for label, svc, src, tgt, exp in CASES:
            got, rule = _decide(policy, svc, src, tgt)
            if got != exp:
                where = f"{rule.filepath.name}:{rule.lineno}" if rule else "no rule"
                bad.append(f"{label}: {svc} {src} -> {tgt}: want {exp}, got {got} ({where})")
        return bad

    def test_matrix_stock(self):
        bad = self._run(self.stock)
        self.assertEqual(bad, [], "\n" + "\n".join(bad[:40]))

    def test_matrix_careless_later_file(self):
        # The update-proxy residual is decided by no line of ours, by design
        # until it is decided: a later file decides it.
        bad = [b for b in self._run(self.careless)
               if not b.startswith("residual: an AI template's updates")
               # Whonix's own rules, which a careless file sorting before them overrides.
               and not b.startswith("stock: ")
               # A dialog this file leaves to Qubes' own default, as stock Qubes does.
               and not (b.startswith("upstream: ") and " want ask, got allow" in b)]
        self.assertEqual(bad, [], "\n" + "\n".join(bad[:40]))

    def _run_rulebook(self, policy, column):
        bad = []
        for label, svc, src, tgt, stock, careless in RULEBOOK:
            exp = stock if column == "stock" else careless
            got, rule = _decide(policy, svc, src, tgt)
            if got != exp:
                where = f"{rule.filepath.name}:{rule.lineno}" if rule else "no rule"
                bad.append(f"{label}: {svc} {src} -> {tgt}: want {exp}, got {got} ({where})")
        return bad

    def test_a_stray_badge_opens_no_management_or_held_qube(self):
        two = _load({"30-qmcp-work.policy": instance.render(OURS.read_text(), "work")})
        after = _load({"30-qmcpz-work.policy": instance.render(OURS.read_text(), "work")})
        for policy in (self.stock, self.careless, two, after):
            bad = []
            for label, svc, src, tgt, exp in _badged_cases():
                got, rule = _decide(policy, svc, src, tgt, sysinfo=BADGED_SYSINFO)
                if got != exp:
                    where = f"{rule.filepath.name}:{rule.lineno}" if rule else "no rule"
                    bad.append(f"{label}: {svc} {src} -> {tgt}: want {exp}, got {got} ({where})")
            self.assertEqual(bad, [], "\n" + "\n".join(bad[:40]))
        # Residual: a lead badge with neither qmcp-lead nor ai-managed beside it
        # still reaches a badged qube's firewall through B, where no other
        # instance's file sorts first: A9 cannot name every source there, since
        # another instance's qmcp-mgmt reads and writes its own held qubes'.
        for policy in (self.stock, self.careless, after):
            for tgt in ("qmcp-mgmt", "qmcp-mgmt-tpl", "qmcp-mgmt-work", "work-held"):
                for svc in ("admin.vm.firewall.Get", "admin.vm.firewall.Set"):
                    self.assertEqual(_decide(policy, svc, "stray-leadbadge-p01", tgt,
                                             sysinfo=BADGED_SYSINFO)[0],
                                     "allow target=@adminvm", (svc, tgt))
        # Positive control: without the mcp-mgmt lines the slot line opens it.
        cut = [r for r in self.stock.rules
               if not (r.filepath.name == OURS.name
                       and str(r).split()[3] == "@tag:mcp-mgmt")]
        self.assertEqual(_decide(self.stock, "qubes.VMShell", "lead-p01", "qmcp-mgmt-work",
                                 rules=cut, sysinfo=BADGED_SYSINFO)[0], "allow user=root")

    def test_rulebook_stock(self):
        bad = self._run_rulebook(self.stock, "stock")
        self.assertEqual(bad, [], "\n" + "\n".join(bad[:40]))

    def test_rulebook_careless_later_file(self):
        bad = self._run_rulebook(self.careless, "careless")
        self.assertEqual(bad, [], "\n" + "\n".join(bad[:40]))

    def _ours(self, policy):
        return [r for r in policy.rules if pathlib.Path(r.filepath).name == OURS.name]

    def test_vmshell_decides_as_the_services_it_replaced(self):
        """qubes.VMShell, by this file's own lines, answers every source and
        target of the fleet as the in-qube command and copy services it
        replaced did, from the table frozen before the change: the same
        allows (as root), the same denies, and no line where they had none.
        qmcp-mgmt is no source there: it has no shell into any qube."""
        rows = [l.split() for l in EXEC_BEFORE.read_text().splitlines()
                if l.strip() and not l.startswith("#")]
        self.assertEqual(rows[0][0], "targets")
        targets = rows[0][1:]
        sources = [r[0] for r in rows[1:]]
        # Fixtures added after the table was frozen are judged by the matrix only.
        later = {"ai-sa-g", "lead-mid"}
        self.assertEqual(sorted(sources), sorted(set(FLEET) - {"dom0", MGMT} - later))
        ours = self._ours(self.stock)
        bad = []
        for src, codes in rows[1:]:
            self.assertEqual(len(codes), len(targets), src)
            for tgt, want in zip(targets, codes):
                got, rule = _decide(self.stock, "qubes.VMShell", src, tgt, rules=ours)
                have = "." if rule is None else _EXEC_CODE.get(got, got)
                if have != want:
                    where = f"line {rule.lineno}" if rule else "no rule"
                    bad.append(f"{src} -> {tgt}: was {want}, now {have} ({where})")
        self.assertEqual(bad, [], "\n" + "\n".join(bad[:40]))

    def test_every_rule_decides_a_case(self):
        """Every rule line is the first match of some case, one instance or
        two, so none is dead."""
        every = set(_rule_lines(OURS))
        lines = OURS.read_text().splitlines()
        two = _load({"30-qmcp-work.policy": instance.render(OURS.read_text(), "work"),
                     "31-careless.policy": _permissive_text()})
        hit = set()
        mine = [(l, s, a, b, e) for l, s, a, b, e, _ in RULEBOOK]
        # The rendered file keeps every line where it is, so a rule of work's
        # file that decides a case stands for the same line of ours.
        for policy, cases, info in ((self.stock, CASES + mine, None),
                                    (self.careless, CASES + mine, None),
                                    (two, _two_instance_cases(), None),
                                    (self.stock, _badged_cases(), BADGED_SYSINFO),
                                    (two, _badged_cases(), BADGED_SYSINFO)):
            for _label, svc, src, tgt, _exp in cases:
                _got, rule = _decide(policy, svc, src, tgt, sysinfo=info)
                if rule is not None and rule.filepath.name in (OURS.name, "30-qmcp-work.policy"):
                    hit.add(" ".join(lines[rule.lineno - 1].split()))
        dead = sorted(every - hit)
        self.assertEqual(dead, [], "\n" + "\n".join(dead))

    def test_every_rule_is_load_bearing(self):
        """Teeth: remove each rule line in turn (from every instance's file, as
        removing it from ours would); some case it decides must then be
        answered differently, beside upstream's files, the careless one, or a
        second instance's file."""
        n_lines = len(_rule_lines(OURS))
        work = "30-qmcp-work.policy"
        two = _load({work: instance.render(OURS.read_text(), "work"),
                     "31-careless.policy": _permissive_text()})
        self.assertEqual([len(self._ours(p)) for p in (self.stock, self.careless, two)],
                         [n_lines] * 3)
        one = [(s, a, b) for _l, s, a, b, _e in CASES] + \
            [(s, a, b) for _l, s, a, b, _x, _y in RULEBOOK]
        badged = [(s, a, b) for _l, s, a, b, _e in _badged_cases()]
        runs = (("stock", self.stock, one, None), ("careless", self.careless, one, None),
                ("two", two, [(s, a, b) for _l, s, a, b, _e in _two_instance_cases()], None),
                ("badged", self.stock, badged, BADGED_SYSINFO),
                ("badged-two", two, badged, BADGED_SYSINFO))
        mine = (OURS.name, work)
        firsts = {}
        for name, policy, cases, info in runs:
            for svc, src, tgt in cases:
                got, rule = _decide(policy, svc, src, tgt, sysinfo=info)
                if rule is not None and pathlib.Path(rule.filepath).name in mine:
                    firsts.setdefault((name, rule.lineno), []).append((svc, src, tgt, got))
        idle = []
        for rule in self._ours(self.stock):
            changed = False
            for name, policy, _cases, info in runs:
                cut = [r for r in policy.rules
                       if not (pathlib.Path(r.filepath).name in mine
                               and r.lineno == rule.lineno)]
                for svc, src, tgt, before in firsts.get((name, rule.lineno), []):
                    if _decide(policy, svc, src, tgt, rules=cut, sysinfo=info)[0] != before:
                        changed = True
                        break
                if changed:
                    break
            if not changed:
                idle.append(f"line {rule.lineno}: {str(rule).strip()}")
        self.assertEqual(idle, [], "rules that decide nothing:\n" + "\n".join(idle))

    def test_sections_in_order(self):
        """First match wins, so where a line sits is part of what it decides:
        each section's lines stay below the ones they must not outrank and
        above the ones they except."""
        lines = _rule_lines(OURS)

        def at(*want):
            found = [i for i, l in enumerate(lines) if l in want]
            self.assertEqual(len(found), len(want), want)
            return found

        mgmt = max(i for i, l in enumerate(lines) if l.split()[2] == MGMT
                   and l.split()[4] == "allow" and l.startswith("admin."))
        a0 = at("* * @anyvm @tag:qmcp-blocked deny", "* * @anyvm @tag:qmcp-quarantine deny")
        a1 = at("* * @tag:ai-managed @dispvm deny", "* * @anyvm @dispvm:@tag:ai-managed deny")
        a2 = at(*(f"{s} * @tag:ai-managed @anyvm deny" for s in EXEC_FAMILY[1:]))
        a3 = at(f"* * @tag:ai-managed {HUB} deny")
        a4 = at("* * @tag:ai-managed @tag:qmcp-lead deny")
        a5 = at("* * @tag:ai-dump @tag:ai-managed deny",
                "qubes.ConnectTCP * @tag:ai-managed @tag:ai-dump deny")
        a9 = at(*A9_LINES)
        a6 = [i for i, l in enumerate(lines) if l.startswith("qubes.ConnectTCP +11434 ")]
        a8 = at(f"admin.vm.firewall.Set * {HUB} @tag:qmcp-lead deny",
                f"admin.vm.firewall.Reload * {HUB} @tag:qmcp-lead deny")
        a7 = at("* * @tag:ai-managed @tag:qmcp-guarded deny")
        b = [i for i, l in enumerate(lines) if l.split()[2].startswith("@tag:qmcp-proj-")
             or l.split()[2].startswith("@tag:qmcp-lead-") and not l.startswith("qubes.ConnectTCP")]
        c = [i for i, l in enumerate(lines) if l.split()[2] == "@tag:qmcp-lead"
             and l.split()[3] == MGMT and l.split()[4] == "allow"]
        d1 = at("qubes.VMShell * @tag:ai-managed @anyvm deny")
        d2 = at("* * @tag:ai-managed @adminvm deny")
        d3 = at(*(f"{m} * @tag:ai-managed @anyvm deny" for m in ADMIN_METHODS))
        d4 = at("qubes.ConnectTCP * @tag:ai-managed @anyvm deny")
        e2 = at(f"qubes.VMShell * {HUB} @tag:ai-managed allow user=root",
                f"admin.vm.firewall.Set * {HUB} @tag:ai-managed allow target=@adminvm")
        f = at("qubes.Filecopy * @tag:ai-managed @anyvm ask")
        g = at(f"qubes.Filecopy * {HUB} @anyvm ask")
        h = at(f"* * {HUB} @adminvm deny", f"* * {HUB} @anyvm deny")
        self.assertEqual(len(a6), len(SLOTS) - 1)
        self.assertEqual(len(b), 5 * (len(SLOTS) - 1) + 2 * len(SLOTS))
        self.assertEqual(len(c), len(LEAD_WRAPPERS))
        order = [("M", [mgmt]), ("A0", a0), ("A1", a1), ("A2", a2), ("A3", a3), ("A4", a4),
                 ("A5", a5), ("A6", a6), ("A8", a8), ("A7", a7), ("B", b), ("C", c),
                 ("D1", d1), ("D2", d2), ("D3", d3), ("D4", d4), ("E2", e2), ("F", f),
                 ("G", g), ("H", h)]
        for (upper, s1), (lower, s2) in zip(order, order[1:]):
            self.assertLess(max(s1), min(s2), f"{upper} must sit above {lower}")
        self.assertEqual(max(h), len(lines) - 1, "H is last")
        # A9 refuses what A6 and B would open, so it sits above both, below M.
        self.assertLess(max(mgmt, max(a0)), min(a9), "M and A0 must sit above A9")
        self.assertLess(max(a9), min(a6 + b), "A9 must sit above A6 and B")

    #: The sources that appear, and those that may be given anything.
    SLOT_SOURCES = ({"@tag:qmcp-lead"} | {f"@tag:qmcp-lead-{s}" for s in SLOTS[1:]}
                    | {f"@tag:qmcp-proj-{s}" for s in SLOTS})

    def _fields(self):
        return [(n, l.split()) for n, l in enumerate(OURS.read_text().splitlines(), 1)
                if l.strip() and not l.lstrip().startswith("#")]

    def test_parses_alone(self):
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="qmcp-alone-"))
        self.addCleanup(shutil.rmtree, tmp)
        shutil.copy(OURS, tmp / OURS.name)
        FilePolicy(policy_path=tmp)

    def test_sources_are_known(self):
        # The held, blocked, entry and marker tags, the drop boxes and @anyvm only deny.
        # Whonix's anonymous workstations (anon-vm) only deny, keeping Whonix's own
        # refusal above the dialog lines. A drop box only denies or asks: the
        # operator's dialog back into AI space, as in stock Qubes.
        deny_only = {"@anyvm", "@tag:qmcp-blocked", "@tag:qmcp-quarantine",
                     "@tag:qmcp-birth", "@tag:qmcp-adopt", "@tag:mcp-ai", "@tag:anon-vm"}
        ask_only = {"@tag:ai-dump"}
        known = {HUB, MGMT, "@tag:ai-managed"} | self.SLOT_SOURCES
        bad = [(n, f) for n, f in self._fields() if f[2] not in known | deny_only | ask_only]
        self.assertEqual(bad, [])
        bad = [(n, f) for n, f in self._fields()
               if f[4] in ("allow", "ask") and f[2] not in known | ask_only]
        self.assertEqual(bad, [], "an allow or ask for a source that is no principal")
        bad = [(n, f) for n, f in self._fields() if f[2] in ask_only and f[4] == "allow"]
        self.assertEqual(bad, [], "a drop box gets no allow")

    def test_every_slot_has_exactly_its_block(self):
        """No slot line reaches across slots, and none is missing or extra: a
        typo in one slot of sixteen would otherwise read like all the rest."""
        import re
        slot_lines = {}
        for n, f in self._fields():
            tags = [x for x in (f[2], f[3])
                    if re.match(r"@tag:qmcp-(lead|proj|dump|model)-p\d\d$", x)]
            if tags:
                slots = {x[-3:] for x in tags}
                self.assertEqual(len(slots), 1, f"line {n} crosses slots: {f}")
                slot_lines.setdefault(slots.pop(), set()).add(" ".join(f))
        self.assertEqual(sorted(slot_lines), SLOTS)
        for s in SLOTS:
            L, M, D = f"@tag:qmcp-lead-{s}", f"@tag:qmcp-proj-{s}", f"@tag:qmcp-dump-{s}"
            want = {f"qubes.Filecopy * {M} {M} allow", f"qubes.Filecopy * {M} {D} allow"}
            if s != "p00":
                want |= {f"qubes.VMShell * {L} {M} allow user=root",
                         f"admin.vm.firewall.Get * {L} {M} allow target=@adminvm",
                         f"admin.vm.firewall.Set * {L} {M} allow target=@adminvm",
                         f"admin.vm.firewall.Reload * {L} {M} allow target=@adminvm",
                         f"qubes.Filecopy * {L} {M} allow",
                         f"qubes.ConnectTCP +11434 {L} @tag:qmcp-model-{s} allow"}
            self.assertEqual(slot_lines[s], want, s)

    def test_the_hub_reaches_mgmt_only_through_the_services(self):
        # Every qmcp.* line into qmcp-mgmt routes a service qmcp-mgmt serves:
        # a service the library dropped leaves no allow behind.
        sys.path.insert(0, str(HERE.parent / "dom0"))
        # The library learns its instance from its own qube's name, which dom0
        # cannot read (`qubesdb-read /name`): this run asks for the default.
        with mock.patch.dict(os.environ, {"QMCP_INSTANCE": os.environ.get("QMCP_INSTANCE", "")}):
            from qmcp import services
        self.assertEqual(sorted(WRAPPERS), sorted(services.SERVICES))
        hub = [(f[0], f[3], f[4]) for n, f in self._fields() if f[2] == HUB and f[3] == MGMT]
        self.assertEqual(sorted(hub), sorted((w, MGMT, "allow") for w in WRAPPERS))

    def test_leads_reach_mgmt_only_through_their_services(self):
        lead = [(f[0], f[3], f[4]) for n, f in self._fields() if f[2] == "@tag:qmcp-lead"]
        # Beside its services, the tag is named only as a source A9 refuses.
        a9 = [tuple(l.split()[i] for i in (0, 3, 4)) for l in A9_LINES
              if l.split()[2] == "@tag:qmcp-lead"]
        self.assertEqual(sorted(lead), sorted([(w, MGMT, "allow") for w in LEAD_WRAPPERS] + a9))
        self.assertEqual(len(a9), 12)

    def test_admin_api_list_is_complete(self):
        denied = {f[0] for n, f in self._fields()
                  if f[1:5] == ["*", "@tag:ai-managed", "@anyvm", "deny"]}
        missing = sorted(set(ADMIN_METHODS + POLICY_API) - denied)
        self.assertEqual(missing, [], "admin or policy methods with no AI-space deny")

    def test_dialog_free_copies_stay_inside_a_slot(self):
        for n, f in self._fields():
            if f[0] == "qubes.Filecopy" and f[4] == "allow":
                self.assertRegex(f[2], r"^@tag:qmcp-(lead|proj)-p\d\d$", f)
                self.assertRegex(f[3], r"^@tag:qmcp-(proj|dump)-p\d\d$", f)
                self.assertEqual(f[2][-3:], f[3][-3:], f)

    def test_hub_is_a_name_never_a_tag(self):
        self.assertTrue(any(f[2] == HUB for n, f in self._fields()))
        self.assertFalse(any(x == f"@tag:{HUB}" for n, f in self._fields() for x in f[2:4]))

    def test_no_comment_on_a_rule_line(self):
        for n, line in enumerate(OURS.read_text().splitlines(), 1):
            if line.strip() and not line.lstrip().startswith("#"):
                self.assertNotIn("#", line, f"line {n}")


def _two_instance_cases():
    c = []
    add = lambda *a: c.append(a)  # noqa: E731
    W, WHUB = "qmcp-mgmt-work", "mcp-control-work"
    mine = {MGMT: ["ai-work", "ai-born", "gw-use"], W: ["work-w1", "work-born", "work-gw"]}
    for me, other in ((MGMT, W), (W, MGMT)):
        own_tag = "admin.vm.tag.Set+" + ("ai-managed" if me == MGMT else "work-managed")
        for m in ("admin.vm.property.Get", "admin.vm.tag.List", "admin.Events+", "admin.vm.Kill",
                  own_tag, "admin.vm.property.Set+netvm", "qubes.VMShell"):
            for t in mine[me]:
                # No instance's qmcp-mgmt runs a shell in any qube, its own included.
                exp = "deny" if m == "qubes.VMShell" else "allow target=dom0"
                if t.endswith("gw-use") or t == "work-gw":
                    exp = "allow target=dom0" if m in ("admin.vm.property.Get", "admin.vm.tag.List",
                                                       "admin.Events+") else "deny"
                add("an instance reaches its own", m, me, t, exp)
            for t in mine[other]:
                add("an instance reaches nothing of the other", m, me, t,
                    "deny notify=no" if m == "admin.vm.tag.List" else "deny")
        add("each reads only its own file", "policy.Get+30-qmcp-work", me, "@adminvm",
            "allow target=dom0" if me == W else "deny")
        add("each reads only its own file", "policy.Get+30-qmcp", me, "@adminvm",
            "allow target=dom0" if me == MGMT else "deny")
    add("held in work", "admin.vm.tag.Remove+work-quarantine", W, "work-held", "allow target=dom0")
    # The Whonix and disposable lines, as the renderer writes them.
    add("work never makes a Whonix gateway", "admin.vm.feature.Set+whonix-gw", W, "work-w1", "deny")
    add("work: whonix-updatevm on a template", "admin.vm.tag.Set+whonix-updatevm", W, "work-tpl",
        "allow target=dom0")
    add("work: whonix-updatevm on no AppVM", "admin.vm.tag.Set+whonix-updatevm", W, "work-w1",
        "deny")
    add("work: anon-vm kept on a copy", "admin.vm.tag.Set+anon-vm", W, "work-w1",
        "allow target=dom0")
    add("work never takes off mcp-ai", "admin.vm.tag.Remove+mcp-ai", W, "work-w1", "deny")
    add("work's gateway commands no Whonix qube", "whonix.GatewayCommand+stop", "work-anon-gw",
        "anon-wk", "deny")
    add("no Whonix qube reaches work's gateway", "whonix.NewStatus", "anon-wk", "work-anon-gw",
        "deny")
    add("work's birth gets no stock disposable", "qubes.VMShell", "work-born-dd", "@dispvm", "deny")
    # Neither qmcp-mgmt puts the other instance's badges on its own qube: the
    # other file sorts first and would route on them.
    for t in ("work-managed", "work-lead", "work-lead-p01", "work-proj-p01"):
        add("no instance badges its qube into another", f"admin.vm.tag.Set+{t}", MGMT, "ai-work", "deny")
    for t in ("ai-managed", "qmcp-lead", "qmcp-lead-p01", "qmcp-proj-p01"):
        add("no instance badges its qube into another", f"admin.vm.tag.Set+{t}", W, "work-w1", "deny")
    # A held or blocked qube also wears mcp-held: every file keeps its own
    # AI space and hub out of it, whichever file sorts first.
    for svc in ("qubes.Filecopy", "qubes.OpenInVM", "qubes.ClipboardPaste", "qubes.SomethingNew"):
        for src in ("work-w1", "mcp-control-work"):
            for tgt in ("w-p01-held", "w-p01-blocked"):
                add("no instance reaches another's held qube", svc, src, tgt, "deny")
        for src in ("ai-work", HUB):
            add("no instance reaches another's held qube", svc, src, "work-held", "deny")
    # Every AI qube also wears mcp-ai: no instance's AI or hub gets a dialog
    # into a disposable of another instance's AI template, whichever file sorts first.
    for svc in ("qubes.Filecopy", "qubes.OpenInVM", "qubes.OpenURL", "qubes.VMShell"):
        for src in ("work-w1", "mcp-control-work"):
            for dvm in ("born-blocked-dvm", "adopt-held-dvm"):
                add("no instance opens another's held template's disposable", svc, src, "@dispvm:" + dvm, "deny")
            add("no instance opens another's AI disposable", svc, src, "@dispvm:ai-dvm", "deny")
        for src in ("ai-work", HUB):
            add("no instance opens another's AI disposable", svc, src, "@dispvm:work-dvm", "deny")
        for src in ("ai-work", HUB, "personal"):
            for dvm in ("work-born-blocked-dvm", "work-adopt-held-dvm"):
                add("no instance opens another's held template's disposable", svc, src, "@dispvm:" + dvm, "deny")
    for svc in ("qubes.Filecopy", "qubes.OpenInVM"):
        add("no instance's AI reaches another's qmcp-mgmt-tpl", svc, "ai-work", "qmcp-mgmt-tpl-work", "deny")
        add("no instance's AI reaches another's qmcp-mgmt-tpl", svc, "work-w1", "qmcp-mgmt-tpl", "deny")
    add("held in work", "qubes.VMShell", W, "work-held", "deny")
    add("held in work", "qubes.VMShell", WHUB, "work-held", "deny")
    for w in WRAPPERS:
        add("work's hub calls work's qmcp-mgmt", w, WHUB, W, "allow")
        add("work's hub never the default's", w, WHUB, MGMT, "deny")
        add("the default hub never work's", w, HUB, W, "deny")
        add("work's lead calls work's qmcp-mgmt", w, "work-lead", W,
            "allow" if w in LEAD_WRAPPERS else "deny")
        add("work's lead never the default's", w, "work-lead", MGMT, "deny")
        add("the default lead never work's", w, "lead-p01", W, "deny")
    add("work lead exec its member", "qubes.VMShell", "work-lead", "work-member", "allow user=root")
    add("default lead exec work's member", "qubes.VMShell", "lead-p01", "work-member", "deny")
    add("work lead exec default's member", "qubes.VMShell", "work-lead", "w-p01-a", "deny")
    add("work hub exec its qube", "qubes.VMShell", WHUB, "work-w1", "allow user=root")
    add("work hub exec default's", "qubes.VMShell", WHUB, "ai-work", "deny")
    add("default hub exec work's", "qubes.VMShell", HUB, "work-w1", "deny")
    add("work hub firewall default's", "admin.vm.firewall.Set", WHUB, "ai-work", "deny")
    # Across instances an AI qube meets the other instance's hub, leads and AI
    # qubes as it meets any operator qube: the operator's dialog for a copy or
    # an open, nothing else. Pinned so a change shows.
    for src, dst in (("ai-work", WHUB), ("work-w1", HUB), ("work-w1", "lead-p01"),
                     ("work-lead", "ai-work"), ("lead-p01", "work-member")):
        for svc, exp in (("qubes.Filecopy", "ask"), ("qubes.OpenInVM", "ask"),
                         ("qubes.OpenURL", "ask"), ("qubes.ClipboardPaste", "ask"),
                         ("qubes.VMShell", "deny"), ("qubes.StartApp", "ask"),
                         ("qubes.ConnectTCP", "deny"), ("qubes.VMShell", "deny"),
                         ("qubes.SomethingNew", "deny")):
            add("across instances", svc, src, dst, exp)
    # Whichever file sorts first, no instance's AI space, hub or qmcp-mgmt
    # reaches another instance's qmcp-mgmt (the shared tag mcp-mgmt).
    for svc in ("qubes.Filecopy", "qubes.OpenInVM", "qubes.OpenURL", "qubes.ClipboardPaste",
                "qubes.SomethingNew"):
        for src in ("work-w1", "work-lead", "work-member", WHUB, W):
            add("nothing reaches the default qmcp-mgmt", svc, src, MGMT, "deny")
        for src in ("ai-work", "lead-p01", "w-p01-a", HUB, MGMT):
            add("nothing reaches work's qmcp-mgmt", svc, src, W, "deny")
    return c


class TwoInstances(unittest.TestCase):
    """The default instance and "work", both installed."""

    @classmethod
    def setUpClass(cls):
        cls.work_text = instance.render(OURS.read_text(), "work")
        extra = {"30-qmcp-work.policy": cls.work_text}
        cls.stock = _load(extra)
        cls.careless = _load(dict(extra, **{"31-careless.policy": _permissive_text()}))
        # Every instance's file sorts before the default one ("-" < "."); this
        # name makes it sort after, so the answers are shown not to rest on order.
        cls.after = _load({"30-qmcpz-work.policy": cls.work_text})

    def _run(self, policy):
        bad = []
        for label, svc, src, tgt, exp in _two_instance_cases():
            got, rule = _decide(policy, svc, src, tgt)
            if got != exp:
                where = f"{rule.filepath.name}:{rule.lineno}" if rule else "no rule"
                bad.append(f"{label}: {svc} {src} -> {tgt}: want {exp}, got {got} ({where})")
        return bad

    def test_matrix_stock(self):
        bad = self._run(self.stock)
        self.assertEqual(bad, [], "\n" + "\n".join(bad[:40]))

    def test_matrix_other_file_order(self):
        bad = self._run(self.after)
        self.assertEqual(bad, [], "\n" + "\n".join(bad[:40]))

    def test_residual_without_marker(self):
        # 1.x never set mcp-held or mcp-ai (the migration adds them), so in
        # production order the other instance's dialog matches before the default
        # file's A0 or A1; with the default file first, those decide. Pinned both
        # ways until migration puts the markers on.
        for src in ("work-w1", "mcp-control-work"):
            for tgt in ("@dispvm:bare-held-dvm", "old-held", "@dispvm:old-ai-dvm"):
                with self.subTest(src=src, tgt=tgt):
                    self.assertEqual(_decide(self.stock, "qubes.Filecopy", src, tgt)[0], "ask")
                    self.assertEqual(_decide(self.after, "qubes.Filecopy", src, tgt)[0], "deny")

    def test_matrix_careless_later_file(self):
        # A later allow-all file turns stock's asks into allows. Across
        # instances an AI qube meets the other instance's hub, leads and AI
        # qubes as any operator qube, so a service no file names
        # (here qubes.SomethingNew) falls to that later file too; every other
        # deny must hold.
        bad = [b for b in self._run(self.careless)
               if not (b.startswith("across instances: ") and " want ask, got allow" in b
                       or b.startswith("across instances: qubes.SomethingNew ")
                       and " want deny, got allow (31-careless.policy:" in b)]
        self.assertEqual(bad, [], "\n" + "\n".join(bad[:40]))

    def test_render_keeps_shape_and_leaves_no_default_name(self):
        ours = OURS.read_text().splitlines()
        work = self.work_text.splitlines()
        self.assertEqual(len(ours), len(work))
        self.assertEqual(instance.default_names_in_rules(self.work_text), set())
        for a, b in zip(ours, work):
            if a.strip() and not a.lstrip().startswith("#"):
                self.assertEqual(a.split()[0], b.split()[0], "service names never change")

    def test_render_accepts_and_parses(self):
        import re
        name_ok = re.compile(r"\A[a-zA-Z][a-zA-Z0-9_.-]*\Z")
        for good in ("a", "a1", "abcdefgh"):
            text = instance.render(OURS.read_text(), good)
            StringPolicy(policy={"__main__": text})
            for q in instance.QUBES.values():
                name = q.format(n=good)
                self.assertTrue(name_ok.match(name) and len(name) <= 31
                                and not name.endswith("-dm"), name)

    def test_render_renames_tag_arguments(self):
        self.assertIn("admin.vm.tag.Set", self.work_text)
        self.assertRegex(self.work_text, r"admin\.vm\.tag\.Set +\+work-lead-p01 ")
        self.assertNotRegex(self.work_text, r"admin\.vm\.tag\.Set +\+(ai|qmcp)-")
        # Whonix's names are Whonix's in every instance.
        for arg in ("anon-vm", "whonix-updatevm"):
            self.assertRegex(self.work_text, rf"admin\.vm\.tag\.Set +\+{arg} ")
        self.assertRegex(self.work_text, r"admin\.vm\.feature\.Set +\+whonix-gw ")

    def test_leftover_check_sees_every_kind(self):
        for line in ("x +qmcp-blocked a b allow", "x * a b allow target=qmcp-mgmt",
                     "x * a b allow user=qmcp-mgmt", "x * a b ask default_target=mcp-control",
                     "x +30-qmcp a b allow", "x * qmcp-mgmt-tpl b deny", "x * @tag:ai-dump b deny"):
            self.assertNotEqual(instance.default_names_in_rules(line + "\n"), set(), line)

    def test_render_refuses(self):
        for bad in ("ai", "qmcp", "mcp", "dm", "anon", "created", "disp", "tpl", "guivm",
                    "audiovm", "relayvm", "Work", "9x",
                    "toolongnm", "a-b", "", "work\n"):
            with self.assertRaises(instance.RenderError, msg=bad):
                instance.render(OURS.read_text(), bad)
        with self.assertRaises(instance.RenderError):
            instance.render("qubes.Filecopy * @tag:qmcp-newbadge @anyvm deny\n", "work")
        for line in ("qubes.Filecopy * some-operator-qube @anyvm deny",
                     "qubes.Filecopy * @tag:qmcp-leader @anyvm deny",
                     "admin.vm.tag.Set +backup-restore-mgmt qmcp-mgmt @tag:ai-managed allow",
                     "admin.vm.feature.Set +qmcp-id qmcp-mgmt @tag:ai-managed allow",
                     "qubes.Filecopy * @anyvm +x deny",
                     "!include include/admin-local-rwx", "qubes.Filecopy * @anyvm",
                     "# c\rqubes.VMShell * @tag:qmcp-lead-p01 sys-net allow",
                     "# c\x0bqubes.VMShell * @tag:qmcp-lead-p01 @anyvm allow"):
            with self.assertRaises(instance.RenderError, msg=line):
                instance.render(line + "\n", "work")
        self.assertIn("@tag:mcp-mgmt", self.work_text, "the shared tag is never renamed")


if __name__ == "__main__":
    unittest.main()
