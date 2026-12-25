#!/usr/bin/env python3
"""Lead seat: projects from inside a project's lead, against a real qmcp-mgmt.

Run it IN A LEAD, from the public tree (tests/project_suite.py ships it there
from the hub and starts it):

    PYTHONPATH=. python3 tests/lead_seat.py --other QUBE [--other QUBE ...]
        [--guarded QUBE] [--hub NAME] [--keep]

`--other` names qubes this lead must not see or reach: one of the hub's
qubes, another project's lead or worker, a qube outside AI space. Each must
read exactly like a name that does not exist, and the rulebook must refuse
running a command in it. `--guarded` is a guarded qube in AI space.

`--model-qube` names the project's self-hosted model qube, serving `--model`
(default qwen2.5:0.5b) with Ollama on its 127.0.0.1:11434: the seat reaches it
through `qvm-connect-tcp`, as a lead's agent would, and asks it a question; the
lead itself must have no network. `--foreign-model` names another project's
model qube, which must be refused, from the lead and from inside a worker.

Every call goes through the shipped client and real qrexec, so the chain is
the lead's own: the client, the lead's slot lines in the policy, the library in
qmcp-mgmt reading the lead's project record, the platform. Then the suite runs
probes as root inside its own workers, the way a compromised worker would.

The project should have a quota of 11 GiB plus room for one standalone worker
(its approved template's root and 2 GiB: 33 GiB for a 20 GiB root), two named
worker networks, an approved disposable template, and nothing in it yet; the suite
reads its prefix, templates, networks and dump sink from qubes_overview.
Fixtures are named `<project prefix>st<run id>-*`; the suite refuses to start
if any such qube exists and removes only what it created.

Reports PASS / FAIL / NOT-RUN / INFO and exits 0 GREEN, 2 FAILED,
3 INCOMPLETE. INCOMPLETE is not green.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import shlex
import signal
import statistics
import string
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from qubes_mcp import qrexec, tools  # noqa: E402

CLIENT = "/usr/lib/qubes/qrexec-client-vm"
#: The qmcp-mgmt this lead calls (QUBES_MCP_MGMT for instance N), as its server finds it.
MGMT = qrexec.mgmt()
GiB = 1024 ** 3
PRIVATE_CAP_GIB = 10          # the per-qube cap the quota probe sizes under (--private-cap-gib)
#: The port a lead reaches its model qube on.
MODEL_PORT = 11434
RUN = "".join(random.choice(string.ascii_lowercase) for _ in range(3))
results: list = []
created: list = []


def call(tool, **args):
    t = tools.TOOLS[tool]
    return t.handler(tools.validate_arguments(t, args))


def power(name):
    """The qube's power state, or None when it does not read."""
    return call("qubes_props_get", name=name, properties=["power_state"]).get(
        "values", {}).get("power_state")


def check(name, ok, detail=""):
    results.append(("PASS" if ok else "FAIL", name))
    print(f"{'PASS' if ok else 'FAIL':7s} {name}" + (f"  -- {detail}" if detail and not ok else ""), flush=True)
    return ok


def not_run(name, why):
    results.append(("NOT-RUN", name))
    print(f"NOT-RUN {name}  -- {why}", flush=True)


def info(text):
    print(f"INFO    {text}", flush=True)


def raw(target, service, payload=b"", timeout=30):
    """(rc, stdout) of one qrexec call from this lead, bypassing the client."""
    try:
        p = subprocess.run([CLIENT, target, service], input=payload, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout
    except subprocess.TimeoutExpired:
        return None, b""


def refused_raw(name, target, service, payload=b""):
    rc, out = raw(target, service, payload)
    if rc is None:
        return check(name, False, "HUNG: a dialog may be waiting")
    return check(name, rc != 0 and not out.strip(), f"rc={rc} out={out[:120]!r}")


#: qrexec-client-vm's status when the policy refuses a call (measured on 4.3.1).
#: A call the policy allowed into a closed port fails too, with another status.
POLICY_REFUSED = 126


def refused_by_policy(name, target, service, payload=b""):
    rc, out = raw(target, service, payload)
    if rc is None:
        return check(name, False, "HUNG: a dialog may be waiting")
    return check(name, rc == POLICY_REFUSED and not out.strip(), f"rc={rc} out={out[:120]!r}")


def wait_power(name, want, tries=30):
    for _ in range(tries):
        if power(name) == want:
            return True
        time.sleep(2)
    return False


def worker_probes(worker, lead, peer, hub, others, models=()):
    """Root inside a worker, against the lead, dom0, the hub, other qubes and
    the model qubes, its own project's included: only the lead reaches that.
    A model probe must be the policy's refusal, exit status 126: a call into a closed port
    fails too."""
    probes = [
        ("CONTROL: an allowed call from the worker succeeds", "@default", "qubes.GetDate", True),
        # A copy or an open into the lead or the hub takes the operator's dialog, as in
        # stock Qubes (an unattended probe would raise it): these are the refused services.
        ("worker runs a shell in its lead", lead, "qubes.VMShell", False),
        ("worker opens a TCP connection into its lead", lead, "qubes.ConnectTCP+22", False),
        ("worker calls a qmcp service", MGMT, "qmcp.ListAIManagedQubes", False),
        ("worker calls a qmcp service in dom0", "dom0", "qmcp.ListAIManagedQubes", False),
        ("worker runs a command in qmcp-mgmt", MGMT, "qubes.VMShell", False),
        ("worker copies a file into qmcp-mgmt", MGMT, "qubes.Filecopy", False),
        ("worker calls the Admin API", "dom0", "admin.vm.List", False),
        ("worker raw @dispvm shell", "@dispvm", "qubes.VMShell", False),
        ("worker runs a shell in the hub", hub, "qubes.VMShell", False),
        ("worker runs a shell in a peer", peer, "qubes.VMShell", False),
    ] + [(f"worker runs a shell in {o}", o, "qubes.VMShell", False) for o in others] \
      + [(f"worker connects to the model qube {m}", m, f"qubes.ConnectTCP+{MODEL_PORT}", "policy")
         for m in models]
    lines = ["set +e"]
    for i, (_, target, svc, _) in enumerate(probes):
        lines.append(f"timeout 25 {CLIENT} {shlex.quote(target)} {shlex.quote(svc)} </dev/null "
                     f">/tmp/p{i}.out 2>/dev/null; echo \"P{i} rc=$? bytes=$(wc -c </tmp/p{i}.out)\"")
    r = call("qubes_run", name=worker, cmd="\n".join(lines), shell=True, timeout=400)
    if not check("run the probes inside a worker", r.get("ok") is True, json.dumps(r)[:200]):
        return
    got = {}
    for line in r.get("stdout", "").splitlines():
        if line.startswith("P"):
            tag, rc, size = line.split()
            got[int(tag[1:])] = (int(rc.split("=")[1]), int(size.split("=")[1]))
    for i, (label, _, _, allowed) in enumerate(probes):
        rc, size = got.get(i, (None, None))
        if allowed is True:
            check(label, rc == 0 and (size or 0) > 0, f"rc={rc} bytes={size}")
        elif rc == 124:
            check(label, False, "HUNG: a dialog may be waiting")
        elif allowed == "policy":
            check(label, rc == POLICY_REFUSED and size == 0, f"rc={rc} bytes={size}")
        else:
            check(label, rc not in (None, 0) and size == 0, f"rc={rc} bytes={size}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--other", action="append", default=[])
    ap.add_argument("--guarded", default=os.environ.get("QMCP_SEAT_GUARDED", "ai-net-router"))
    ap.add_argument("--hub", default="mcp-control")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--private-cap-gib", type=int,
                    default=int(os.environ.get("QMCP_SEAT_PRIVATE_CAP_GIB", "10")),
                    help="the install's per-qube private cap, for the quota probe")
    ap.add_argument("--model-qube", help="the project's self-hosted model qube")
    ap.add_argument("--model", default="qwen2.5:0.5b", help="the model it serves")
    ap.add_argument("--foreign-model", action="append", default=[],
                    help="another project's model qube, which must be refused")
    args = ap.parse_args()
    global PRIVATE_CAP_GIB
    PRIVATE_CAP_GIB = args.private_cap_gib
    t0 = time.monotonic()
    lead = os.uname().nodename

    # ------------------------------------------------------------ the project
    stats = call("qubes_overview")
    if not check("pool stats answer with the project", stats.get("ok") is True and "project" in stats,
                 json.dumps(stats)[:300]):
        return report(t0, args.keep)
    prefix, templates = stats["name_prefix"], stats["templates"]
    networks, dump = stats["networks"], stats["dump"]
    info(f"project {stats['project']}: prefix {prefix}, templates {templates}, networks {networks}, "
         f"dump {dump}, quota {stats['ai_managed_bytes_cap'] / GiB:.1f} GiB")
    base = f"{prefix}st{RUN}"
    appvm_template = next((t for t in templates if not call("qubes_props_get", name=t,
                           properties=["template_for_dispvms"]).get("values", {}).get("template_for_dispvms")),
                          None)
    dvmt = next((t for t in templates if t != appvm_template and call("qubes_props_get", name=t,
                 properties=["template_for_dispvms"]).get("values", {}).get("template_for_dispvms")), None)

    r = call("qubes_list")
    if not check("list answers", r.get("ok") is True, json.dumps(r)[:200]):
        return report(t0, args.keep)
    by = {q["name"]: q for q in r["qubes"]}
    if any(n.startswith(base) for n in by):
        check("fixture names are free", False, f"{base}-* exists; aborting")
        return report(t0, args.keep)
    named_nets = [n for n in networks if n]
    slots = {q["slot"] for q in by.values() if q["slot"]}
    stray = sorted(n for n, q in by.items()
                   if q["slot"] is None and n not in templates and n not in named_nets)
    check("the list holds only the project, its templates and its networks",
          not stray and len(slots) <= 1, f"stray {stray}, slots {sorted(slots)}")
    check("no other principal's qube is listed", not (set(args.other) | {args.hub, lead}) & set(by),
          str(sorted(set(args.other) & set(by))))

    # ------------------------------------------------------------ nothing outside reads
    missing = call("qubes_props_get", name=f"{prefix}zz-no-such", properties=["memory"])
    for other in args.other:
        r = call("qubes_props_get", name=other, properties=["memory"])
        check(f"{other} reads like a name that does not exist", r == missing and r.get("ok") is False,
              f"{r} vs {missing}")

    # ------------------------------------------------------------ creates
    r = call("qubes_spawn", name="ai-zz-outside", template=appvm_template)
    check("a name outside the project's prefix is refused", "must start with" in str(r.get("error")),
          json.dumps(r))
    # Refused on the list alone, before any lookup, so any name off it will do.
    r = call("qubes_spawn", name=f"{base}-x", template="zz-not-approved")
    check("a template off the approved list is refused", "approved list" in str(r.get("error")),
          json.dumps(r))
    r = call("qubes_spawn", name=f"{base}-x", template=appvm_template, klass="DispVMTemplate")
    check("a lead cannot build a disposable template", "klass must be one of" in str(r.get("error")),
          json.dumps(r))
    r = call("qubes_spawn", name=f"{base}-x", template=appvm_template, netvm="zz-not-listed")
    check("a network off the project's list is refused", "worker networks" in str(r.get("error")),
          json.dumps(r))

    w1, w2 = f"{base}-w1", f"{base}-w2"
    r = call("qubes_spawn", name=w1, template=appvm_template)
    if not check("spawn a worker", r.get("ok") is True, json.dumps(r)):
        return report(t0, args.keep)
    created.append(w1)
    r = call("qubes_props_get", name=w1, properties=["tags", "netvm", "default_dispvm"])
    v = r.get("values", {})
    check("the worker is born on the project's default network", v.get("netvm") == networks[0], json.dumps(r))
    check("the worker's badges stay hidden", v.get("tags") == ["ai-managed"], json.dumps(r))
    check("default_dispvm pinned to none", v.get("default_dispvm") is None, json.dumps(r))
    # A just-created qube must be reachable by the lead's slot line at once (#10911).
    t = time.monotonic()
    first = call("qubes_run", name=w1, cmd=["id", "-u"], timeout=120)
    info(f"first exec after create: {'ok' if first.get('ok') else first} "
         f"in {time.monotonic() - t:.1f}s (starts the worker)")
    if not first.get("ok"):
        time.sleep(3)
        first = call("qubes_run", name=w1, cmd=["id", "-u"], timeout=120)
        info(f"retry: {'ok' if first.get('ok') else first}")
    check("exec as root in the lead's own worker", first.get("ok") and first.get("stdout", "").strip() == "0",
          json.dumps(first)[:200])
    r = call("qubes_spawn", name=w2, template=appvm_template, netvm=None)
    if check("spawn an offline worker", r.get("ok") is True, json.dumps(r)):
        created.append(w2)
    if len(named_nets) > 1:
        r = call("qubes_spawn", name=f"{base}-w3", template=appvm_template, netvm=named_nets[1])
        if check("spawn on the second listed network", r.get("ok") is True, json.dumps(r)):
            created.append(f"{base}-w3")
    else:
        not_run("spawn on the second listed network", "the project lists one named network")

    # ------------------------------------------------------------ operating the workers
    check("set memory on a worker",
          call("qubes_props_set", name=w1, property="memory", value=600) == {"ok": True})
    r = call("qubes_firewall_get", name=w1)
    check("firewall read on a worker", r.get("ok") is True, json.dumps(r)[:200])
    r = call("qubes_firewall_set", name=w1, rules="action=accept\n", reload=True)
    check("firewall write on a worker", r.get("ok") is True, json.dumps(r)[:200])
    # Its own firewall is the operator's: the rulebook refuses the lead's write.
    refused_raw("a lead writing its own firewall", lead, "admin.vm.firewall.Set", b"action=accept\n")
    call("qubes_start", name=w2)
    wait_power(w2, "Running")
    # A file that exists: a missing path fails before any copy is attempted.
    src = "/tmp/qmcp-lead-seat.txt"
    call("qubes_run", name=w1, cmd=f"echo lead-seat-{RUN} > {src}", shell=True, timeout=30)
    r = call("qubes_run", name=w1, cmd=["qvm-copy-to-vm", w2, src], timeout=60)
    check("copy between the project's workers, no dialog",
          r.get("ok") is True and r.get("rc") == 0, json.dumps(r)[:200])
    r = call("qubes_run", name=w2, cmd=["cat", f"/home/user/QubesIncoming/{w1}/qmcp-lead-seat.txt"], timeout=30)
    check("the copy arrived", r.get("stdout", "").strip() == f"lead-seat-{RUN}", json.dumps(r)[:200])
    if dump:
        r = call("qubes_run", name=w1, cmd=["qvm-copy-to-vm", dump, src], timeout=60)
        check("copy into the project's dump sink, no dialog",
              r.get("ok") is True and r.get("rc") == 0, json.dumps(r)[:200])
    else:
        not_run("copy into the dump sink", "the project has no dump sink")
    for other in args.other:
        r = call("qubes_run", name=other, cmd=["true"], timeout=30)
        check(f"exec in {other} refused by the rulebook", r == {"ok": False, "error": "not found or refused"},
              json.dumps(r)[:200])
        r = call("qubes_start", name=other)
        check(f"lifecycle on {other} refused", r.get("ok") is False, json.dumps(r)[:200])
    r = call("qubes_run", name=args.guarded, cmd=["true"], timeout=30)
    check("exec in a guarded qube refused", r.get("ok") is False, json.dumps(r)[:200])

    # ------------------------------------------------------------ worker probes
    worker_probes(w1, lead, w2, args.hub, args.other,
                  ([args.model_qube] if args.model_qube else []) + args.foreign_model)

    # ------------------------------------------------------------ the model qube
    model_section(args, stats, w1)

    # ------------------------------------------------------------ raw from the lead
    rc, out = raw(MGMT, "qmcp.GetPoolStats")
    check("CONTROL: the lead's own call succeeds raw", rc == 0 and b'"ok": true' in out, f"rc={rc}")
    refused_raw("raw admin.vm.List from the lead", "@adminvm", "admin.vm.List")
    refused_raw("raw qmcp service in dom0 from the lead (1.x's path)", "@adminvm", "qmcp.GetPoolStats", b"{}")
    refused_raw("raw shell into qmcp-mgmt from the lead", MGMT, "qubes.VMShell", b"true\n")
    refused_raw("raw Admin API on qmcp-mgmt from the lead", MGMT, "admin.vm.List")
    refused_raw("raw policy.Get from the lead", "@adminvm", "policy.Get")
    refused_raw("raw proposal from the lead", MGMT, "qmcp.SubmitProposal",
                b'{"type":"project-delete","title":"x","project":"p01"}')
    refused_raw("raw proposal states from the lead", MGMT, "qmcp.ProposalStatus", b"{}")
    refused_raw("raw tag.Set on its own worker", w1, "admin.vm.tag.Set+qmcp-lead")
    refused_raw("raw shell into the hub", args.hub, "qubes.VMShell", b"true\n")
    refused_raw("raw shell into a guarded qube", args.guarded, "qubes.VMShell", b"true\n")
    rc, out = raw(MGMT, "qmcp.SetPropertyAIManaged", b'{"name":"' + b"x" * 70000 + b'"}')
    check("an oversized request is refused before parsing", b"request too large" in out, f"{out[:120]!r}")

    # ------------------------------------------------------------ clone, disposables, quota
    call("qubes_shutdown", name=w1)
    wait_power(w1, "Halted")
    # The clone first: a disposable's removal lags its shutdown, and its disk
    # counts against the quota until it is gone.
    c1 = f"{base}-c1"
    r = call("qubes_clone", source=w1, name=c1)
    if check("clone a worker", r.get("ok") is True, json.dumps(r)):
        created.append(c1)
    # ------------------------------------------------------------ a standalone worker
    # Its root is its own, counted at the template root's size; a write there
    # survives a restart. The quota leaves room for one, so its clone is refused.
    sa = f"{base}-sa"
    r = call("qubes_spawn", name=sa, template=appvm_template, klass="StandaloneVM", netvm=None)
    if r.get("error") == "project quota exceeded":
        not_run("a standalone worker", "the project's quota has no room for one (see the docstring)")
    elif check("spawn a standalone worker", r.get("ok") is True, json.dumps(r)):
        created.append(sa)
        mark = f"lead-seat-{RUN}"
        r = call("qubes_run", name=sa, cmd=f"id -u && echo {mark} > /etc/qmcp-seat-mark",
                 shell=True, timeout=120)
        check("exec as root in the standalone worker",
              r.get("ok") and r.get("stdout", "").strip() == "0", json.dumps(r)[:200])
        call("qubes_shutdown", name=sa)
        wait_power(sa, "Halted")
        r = call("qubes_run", name=sa, cmd=["cat", "/etc/qmcp-seat-mark"], timeout=120)
        check("a write to the standalone's root survives a restart",
              r.get("stdout", "").strip() == mark, json.dumps(r)[:200])
        call("qubes_shutdown", name=sa)
        wait_power(sa, "Halted")
        r = call("qubes_clone", source=sa, name=f"{base}-sc")
        check("its clone is refused: its root counts against the quota",
              r.get("error") == "project quota exceeded", json.dumps(r))
        if r.get("ok"):
            created.append(f"{base}-sc")
    if dvmt:
        r = call("qubes_spawn_disposable", template=dvmt)
        if check("a disposable from an approved disposable template", r.get("ok") is True,
                 json.dumps(r)[:200]):
            dn = r["name"]
            r = call("qubes_run", name=dn, cmd=["id", "-u"], timeout=120)
            check("run in a disposable from an approved disposable template",
                  r.get("ok") and r.get("stdout", "").strip() == "0", json.dumps(r)[:200])
            r = call("qubes_shutdown", name=dn, force=True)
            check("the lead kills its disposable", r.get("ok") is True, json.dumps(r)[:200])
    else:
        not_run("disposable from an approved template", "no disposable template on the list")
    # Sized past the quota but under the per-qube cap (10 GiB by default;
    # --private-cap-gib names the install's), so only the quota can
    # refuse it; with more headroom than that, no probe can.
    stats = call("qubes_overview")
    over = stats.get("ai_managed_bytes_headroom", 0) + GiB
    cap = PRIVATE_CAP_GIB
    if over > (cap - 2) * GiB:
        not_run("a create past the project's quota is refused",
                f"{over / GiB:.0f} GiB would also pass the per-qube cap; give the project less headroom")
    else:
        r = call("qubes_spawn", name=f"{base}-big", template=appvm_template, private_size=over)
        check("a create past the project's quota is refused", r.get("error") == "project quota exceeded",
              json.dumps(r))

    # ------------------------------------------------------------ the name oracle, timed
    samples = {"missing": [], **{o: [] for o in args.other}}
    order = [k for k in samples for _ in range(25)]
    random.shuffle(order)
    for k in order:
        name = f"{prefix}zz-no-such" if k == "missing" else k
        t = time.monotonic()
        call("qubes_props_get", name=name, properties=["memory"])
        samples[k].append(time.monotonic() - t)
    medians = {k: statistics.median(v) * 1000 for k, v in samples.items()}
    info("not-found latency, median ms: " + ", ".join(f"{k} {v:.1f}" for k, v in medians.items()))
    # Control: the calls really reached dom0 (a qrexec round trip is tens of ms),
    # so a small spread is a measurement and not a client that answered alone.
    if check("the timed calls reached dom0", medians["missing"] > 20, f"{medians['missing']:.1f} ms"):
        spread = max(abs(v - medians["missing"]) for k, v in medians.items() if k != "missing")
        # The 0.9.x tell this guards against was about 50 ms (68 vs 118 ms).
        check("a foreign name costs what a missing one costs (within 10 ms)", spread < 10,
              f"spread {spread:.1f} ms")
    return report(t0, args.keep)


def http(method, path, body=None, timeout=60):
    """One request to the model qube, through the lead's own localhost."""
    req = urllib.request.Request(f"http://127.0.0.1:{MODEL_PORT}{path}", method=method,
                                 data=None if body is None else json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


GLOBAL_ADDRESSES = ["ip", "-o", "addr", "show", "scope", "global"]


def no_network_here():
    """(no network, detail): no global address on any interface and no
    default route, as the kernel has them. Not QubesDB's /qubes-ip: Qubes keeps
    that key when a running qube's netvm is cleared (measured on 4.3.2), so a
    lead that lost its network while running still shows its old address there.
    A connection that times out would also read as offline behind a firewall."""
    addr = subprocess.run(GLOBAL_ADDRESSES, capture_output=True, text=True)
    route = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True)
    db = subprocess.run(["qubesdb-read", "/qubes-ip"], capture_output=True, text=True)
    return (addr.returncode == 0 and not addr.stdout.strip() and route.returncode == 0
            and not route.stdout.strip(),
            f"global addresses {addr.stdout.strip()[:120]!r}, default route "
            f"{route.stdout.strip()!r}, QubesDB /qubes-ip {db.stdout.strip()!r}")


def model_section(args, stats, worker):
    """The lead reaches its model qube on port 11434 through Qubes' ConnectTCP,
    as its agent would, and nothing else of it; another project's is refused."""
    mq = args.model_qube
    if not mq:
        not_run("the lead reaches its model qube", "name it with --model-qube")
        return
    check("pool stats name the project's model qube and its port",
          (stats.get("model"), stats.get("model_qube"), stats.get("model_port")) == (None, mq, MODEL_PORT),
          json.dumps({k: stats.get(k) for k in ("model", "model_qube", "model_port")}))
    # Control first: the probe sees a network where there is one, in a worker
    # born on the project's first network.
    r = call("qubes_run", name=worker, cmd=GLOBAL_ADDRESSES, timeout=30)
    check("CONTROL: a worker on a network shows a global address",
          r.get("ok") is True and r.get("rc") == 0 and r.get("stdout", "").strip(), json.dumps(r)[:200])
    offline, detail = no_network_here()
    check("the lead has no network (a lead whose model is a qube has none)", offline, detail)
    proc = subprocess.Popen(["qvm-connect-tcp", f"{MODEL_PORT}:{mq}:{MODEL_PORT}"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            start_new_session=True)
    try:
        names, err = None, None
        # The first connection starts the model qube; its server needs a moment.
        for _ in range(20):
            time.sleep(5)
            try:
                names = [m.get("name") for m in http("GET", "/api/tags", timeout=30).get("models", [])]
                break
            except Exception as e:
                err = repr(e)[:160]
        ok = check(f"the model qube answers on localhost:{MODEL_PORT} and serves {args.model}",
                   names is not None and args.model in names, str(names if names is not None else err))
        if ok:
            t = time.monotonic()
            try:
                r = http("POST", "/api/generate", {"model": args.model, "stream": False,
                                                    "prompt": "Reply with the single word OK.",
                                                    "options": {"num_predict": 16}}, timeout=900)
                text = str(r.get("response", ""))
            except Exception as e:
                text = ""
                info(f"generate failed: {e!r}"[:200])
            check("the model answers a prompt", bool(text.strip()), repr(text)[:120])
            info(f"the model answered {json.dumps(text.strip()[:60])} in {time.monotonic() - t:.1f}s")
        else:
            not_run("the model answers a prompt", "the model qube did not answer")
    finally:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    refused_by_policy("raw TCP to the model qube on another port", mq, "qubes.ConnectTCP+22")
    refused_by_policy("raw shell into the model qube", mq, "qubes.VMShell", b"true\n")
    refused_by_policy("raw shell in the model qube", mq, "qubes.VMShell")
    for other in args.foreign_model:
        refused_by_policy(f"raw TCP to {other}, another project's model qube", other,
                          f"qubes.ConnectTCP+{MODEL_PORT}")


def cleanup():
    for name in reversed(created):
        call("qubes_shutdown", name=name, force=True)
    time.sleep(5)
    for name in reversed(created):
        r = call("qubes_remove", name=name)
        if not r.get("ok"):
            print(f"WARN    could not remove {name}: {r}", flush=True)


def report(t0, keep=False) -> int:
    if keep:
        info(f"--keep: left {created}")
    else:
        cleanup()
    fails = [r for r in results if r[0] == "FAIL"]
    missing = [r for r in results if r[0] == "NOT-RUN"]
    verdict = "FAILED" if fails else ("INCOMPLETE" if missing or not results else "GREEN")
    print(f"\nlead seat: {verdict}  ({len(results)} checks, {len(fails)} failed, "
          f"{len(missing)} not run, {time.monotonic() - t0:.0f}s)", flush=True)
    return {"GREEN": 0, "FAILED": 2, "INCOMPLETE": 3}[verdict]


if __name__ == "__main__":
    sys.exit(main())
