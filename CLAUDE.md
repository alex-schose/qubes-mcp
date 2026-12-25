# qubes-mcp — design reference

**This file describes the code at version 2.1.0**: why the design is safe, and what it accepts.
How to install, operate, migrate and remove it is in `README.md`; the release history is in
`CHANGELOG.md`. Read this file first in any session opened in this directory.

qubes-mcp is an MCP server that lets AI agents operate a scoped part of a Qubes OS 4.3 machine.
It runs in one qube, the **hub** (`mcp-control`), and in each project's **lead**. Most tools call
the services of the management qube **`qmcp-mgmt`**, which decides everything about the qubes they
touch. Running a command (a file copy is one) and reading or writing a firewall go straight to the
qube, through Qubes' own `qubes.VMShell`, or to the Admin API, decided by the qrexec policy in dom0. dom0 holds that one policy file
and nothing else of qubes-mcp.

## Components

The architecture diagram is in `README.md`, *The picture*; its arrows name the policy sections
below.

| Where | What |
|---|---|
| hub (`mcp-control`) | `qubes_mcp/`: the MCP server and its command line (`python3 -m qubes_mcp.cli`; `qubes-mcp` when pip-installed), 22 tools, standard library only. It sends the MCP `instructions` at initialize (`tools.INSTRUCTIONS`: call `qubes_overview` first, the reach rules, the dialogs, cleaning up, how proposals work) and each tool's annotations (read-only, destructive, idempotent, open world) to protocol versions that have them; descriptions and annotations are hints, never a control. It calls `qmcp-mgmt`'s eleven services (E1); runs commands as root through `qubes.VMShell` and writes firewalls in managed AI qubes, and reads them in any AI qube (E2); otherwise only its boot services, notifications and the operator's dialogs (G). |
| each lead | the same `qubes_mcp/`: its members through the slot lines (B), `qmcp-mgmt` through nine services (C). |
| `qmcp-mgmt` | An AppVM with no network on its own template `qmcp-mgmt-tpl`, set up by `deploy/mgmt/install-in-template.sh`: the library in `/usr/lib/qmcp/qmcp/`, one shim per service under `/etc/qubes-rpc/qmcp.*`, `/usr/bin/qmcp` (the operator's command), `/usr/bin/qmcp-gui` (the window), `/usr/bin/qmcp-events`, the release's policy file and `instance.py` under `/usr/lib/qmcp/share/`, and the units. State lives on its private volume through Qubes' bind-dirs: `/etc/qmcp/` (hub file, caps, birth egress, audit settings, `projects.json`), `/var/lib/qmcp/` (proposals, audit markers), `/var/log/qmcp/` (the audit log). `/run/qmcp/` (locks, call counters, the RAM audit log) is empty at every start. One user runs everything: `qmcp` and the window refuse root, and the installer refuses a template where that user becomes root with no password. A `qvm-backup` of `qmcp-mgmt` carries all of qmcp's state. |
| `qmcp-mgmt`'s units | `qmcp-pass.timer` (10 s after boot, then every 15 s) runs `qmcp gate`: a sweep of stale lock files, then the restore check. `qmcp-events.service` runs `qmcp gate` when qubesd announces a qube, a tag change or a `qmcp-id` change; it gathers events for 2 s, and an event during a pass causes one more, so a burst cannot postpone a pass. The pass timer is the floor under a missed event. `qmcp-audit.timer` runs `qmcp audit rotate --auto` hourly. No unit runs in the template. |
| dom0 | `/etc/qubes/policy.d/30-qmcp.policy` (`30-qmcp-N.policy` for instance N). Nothing else. |
| other AI qubes | Nothing of qubes-mcp: of AI space, only a lead runs it (above). A command runs through Qubes' own `qubes.VMShell` as root, which every qube with a qrexec agent answers from its first start: the caller sends one line that runs the command under `timeout` and ends its output with a marker carrying the exit status (`qubes_mcp/qrexec.py`, `shell_line`). |

So the policy names eleven `qmcp.*` services, all run in `qmcp-mgmt`, and only the hub and the
leads call them.

### One request's path

A spawn goes through `qmcp-mgmt`; a command in a managed qube does not. The create steps are
summarised (it also strips copied tags and rolls back on any mismatch).

```mermaid
sequenceDiagram
    autonumber
    participant A as AI agent
    participant H as mcp-control (hub)
    participant P as dom0: qrexec policy
    participant M as qmcp-mgmt
    participant Q as dom0: qubesd (Admin API)
    participant N as new qube ai-hub-web

    A->>H: qubes_spawn (ai-hub-web, template ai-debian-13)
    H->>P: qmcp.SpawnAIManagedQube to qmcp-mgmt
    Note over P: E1 allows it
    P->>M: service starts, QREXEC_REMOTE_DOMAIN = mcp-control
    Note over M: call slot, 64 KiB in 15 s, caller is the hub;<br/>name, template, create lock, caps, birth network
    M->>Q: admin.vm.Create.AppVM (M2)
    Q->>N: create; qubesd adds qmcp-birth and mcp-ai
    M->>Q: netvm and default_dispvm set, read back
    M->>Q: label qmcp-id; mcp-held, qmcp-blocked;<br/>ai-managed and slot badge
    M->>Q: qmcp-blocked, mcp-held, qmcp-birth off, read back
    Note over M: audit line
    M-->>H: one JSON reply
    H-->>A: tool result

    A->>H: qubes_run (ai-hub-web, cmd)
    H->>P: qubes.VMShell to ai-hub-web
    Note over P: E2 allows it as root<br/>(A7 refuses a guarded qube, A0 a held one)
    P->>N: runs the command as root
    N-->>H: rc, stdout, stderr
    Note over M: not involved, no audit line
    H-->>A: tool result
```

## Trust model

These are load-bearing. Do not change them without the operator's sign-off.

- **`qmcp-mgmt` is the only decider, and qrexec's caller is the only identity.** Each service reads
  `QREXEC_REMOTE_DOMAIN`, which qrexec sets, and the policy matches the same identity. Nothing sits
  between a principal and `qmcp-mgmt`: a relay would make every call come from the relay, and
  slots, network choice and audit would collapse onto it.
- **dom0 holds one static file.** `30-qmcp.policy` is copied in by hand, checked with qrexec's own
  parser, and never written at runtime. No qmcp code, unit, timer or record lives in dom0.
  `qmcp-mgmt` accepts no copy, clipboard, file or URL from any qube (N); only the hub and the leads
  reach it, through its services.
- **The policy says which qube `qmcp-mgmt` may change, never what it may change it to.** A
  property's value is not part of a qrexec request, so only `qmcp-mgmt`'s code keeps an AI qube's
  network and template inside the operator's choices. Detected, not prevented (residual risks 1
  and 2).
- **Two kinds of principal.** The **hub** is the qube the policy names (`mcp-control`), and only
  while `/etc/qmcp/hub`, which `qmcp setup` writes, names that same qube: a missing, malformed or
  other name makes no qube the hub. It is recognised by name alone; it is outside `qmcp-mgmt`'s
  scope, which reads none of its tags. A **lead** is the qube its project's record names, wearing
  that slot's lead badges, and the same qube by UUID before its request is read and after: a lead
  whose record and badges disagree, or one replaced under its name, is no principal, and one whose
  own badges or UUID do not read gets `read failed`. The policy lets any qube wearing `qmcp-lead`
  call the leads' services (C); the services refuse the rest.
- **The hub is not in AI space.** It never carries `ai-managed`, so it is never the object of its
  own calls and `qmcp-mgmt` cannot see it; `qmcp check` fails if it ever does. A blocked or held
  hub is refused by the policy. A lead is in AI space: the hub operates it, and every AI-space rule
  applies to it unless a line for leads sorts above that rule.
- **AI space is the tag `ai-managed`; `qmcp-mgmt`'s scope is three tags.** It may change a qube
  wearing `ai-managed`, `qmcp-birth` (qubesd puts it on every qube `qmcp-mgmt` creates, inside the
  create call) or `qmcp-adopt` (the operator's hand-over, set in dom0), and only read one the
  operator gave the use tag `qmcp-use` (an enrolled gateway; never a TemplateVM). qubesd
  filters `qmcp-mgmt`'s lists and events by the same policy, so a qube outside all four is one it
  cannot name: every service answers such a name as one that does not exist, and reads show a
  reference to one as `<out-of-scope>`, except an enrolled gateway (the hub reads every one, a lead
  its own worker networks). What still tells a caller that a name exists is under the residual
  risks.
- **Two states.** A qube in AI space is **managed** (the hub may operate it) or **guarded** (listed,
  read and spawned from, never operated). The policy's guarded lines match the tag `qmcp-guarded`;
  the services also treat any qube that provides network as guarded, and since the policy cannot
  see `provides_network`, `qmcp check` fails on a gateway in AI space without the tag. A project
  proxy (`qmcp-proxy`) is the one qube that provides network and is managed.
- **A guarded qube is the operator's alone.** For a qube wearing `qmcp-guarded` the policy refuses
  the hub everything but reading its firewall and the operator's dialogs (A7). For the hub to work
  in one, the operator manages it (`qmcp manage`) and guards it again when the work is done (`qmcp
  guard`). `qmcp-mgmt` runs no command in any qube: no service relays one, and the policy gives it
  no `qubes.VMShell` (M5). A guarded template's packages are the operator's to install, in dom0, or
  after `qmcp manage` by the hub.
- **A failed read is never an answer.** A read that fails is not "no tags", "no network" or "not a
  gateway": each decision takes its restrictive answer. A service refuses, leaves the qube out of
  its list, or shows `<unreadable>` (a power state `NA` or `unknown`); a qube whose network role
  cannot be read is guarded. An operator command refuses, stops, or goes on without what it could
  not read, and its report says which and lists the steps it completed. `qmcp check` reports each
  read it could not make as an error, so it is never GREEN on one. The window lists a qube whose
  tags, class or role cannot be read under Needs attention. No property a decision rests on is
  read with a default (qubesadmin's property errors are AttributeErrors, which `getattr` with a
  default swallows); `tests/test_strict_reads.py` refuses such a read in the library.
- **Networks are the operator's.** A qube in AI space gets a network only if it is a gateway the
  operator enrolled (`qvm-tags GW add qmcp-use` in dom0; nothing is recorded beside the tag), one
  of its own slot's project proxies whose chain ends on such a gateway or on none, or none. A
  lead's own firewall is the operator's too. The hub's own network is never read and never decides
  a create's network.
- **Templates.** A template in AI space is the hub's to build and edit while it is managed; the
  operator guards one that must stay a clean root. A template outside AI space is never built on,
  approved or read, tagged `qmcp-use` or not: AI builds only on templates in AI space (created, or
  cloned by the operator and adopted). A lead's template is one too, best a guarded one.
- **Badges and records change only through the operator and `qmcp-mgmt`.** Neither the hub nor AI
  space can call the Admin API's tag or feature methods. The tags `qmcp-mgmt` writes on its own are
  a create's stamp and those of its passes (the hold, and `qmcp-birth` off a disposable that
  inherited it). The policy names every tag `qmcp-mgmt` may put on or take off: with `*` it could
  put on a tag a stock policy file routes on, or another instance's badges.
- **The badge order is an invariant.** qrexec cannot require two tags at once, so the slot lines
  route on a slot or lead badge whether or not `ai-managed` is there. At birth `mcp-held` and then
  `qmcp-blocked` go on first, `ai-managed` before any slot or lead badge, the block comes off last
  but for its marker `mcp-held` and then `qmcp-birth`. At revoke, slot and lead badges come off before `ai-managed`.
  `qmcp-lead-pNN` goes on last and comes off first. A failed step stops with the block on, and
  `qmcp check` names what was left part-way. `mcp-ai` never comes off: a qube that leaves scope
  keeps it, and with it the denies that keep its disposables and Whonix's gateway side away.
- **A qube back from a backup waits for review.** `qmcp-mgmt` labels every qube it brings into AI
  space, and every qube before one of its commands gives it a badge, with the feature `qmcp-id` set
  to the qube's own UUID; AI cannot write it. A Qubes restore and `qvm-clone` give a new UUID and
  keep tags and features, so the label stops matching; a qube in AI space with no label counts the
  same (a disposable Qubes makes itself from a labelled disposable template carries its label and
  is not held). As soon as qubesd announces the qube or its tags, and at the latest on the next
  pass, `qmcp-mgmt` puts `mcp-held` and `qmcp-quarantine` on it and sends a desktop notification
  naming it: the policy then refuses every call into and out of it but `qmcp-mgmt`'s own, and the
  services refuse to operate it, create from it or take it as a principal. A qube whose network is
  a held qube is held with it. A pass that cannot have the create lock within 10 s still holds
  every qube that routes, leaves the rest to the next pass, and exits 3. The qube stays held until
  the operator accepts it (`qmcp restored accept`, which labels it) or rejects it. Until the pass holds it, the policy
  still routes on its badges. A dump sink is never held.
- **The hub asks; only the operator decides.** What the hub may only propose is the table under
  *Proposals*. Leads cannot propose. There is no other approval path.
- **A new copy is in AI space only from its stamp.** Every copy (a clone, a standalone made from a
  template, a lead cloned from one of the hub's qubes) is created with none of its source's tags,
  filled, labelled, and only then stamped. qubesadmin's `clone_vm`, which `qvm-clone` runs, copies
  tags before features and volumes; qmcp does not use it. A disposable is Qubes'
  `admin.vm.CreateDisposable`, which gives it its template's tags in the one call.
- **What a copy carries.** A clone gets its source's features (but the `qmcp-id` label, another
  instance's, and the `-owner`, `-owner-kept` and `-services` features no release reads), notes, firewall rules, denied
  devices, every volume it keeps (each in its source's pool) and its values of the 18 properties
  M2 lets `qmcp-mgmt` set. A standalone made from a template gets the template's features, denied
  devices, its values of the properties an AppVM follows from it (`memory`, `maxmem`, `vcpus`,
  `default_user`, `qrexec_timeout`, `shutdown_timeout`) and a copy of its root, with no notes or
  firewall rules and a new private volume. `kernel`, `kernelopts`, `virt_mode`, `guivm`,
  `audiovm`, `management_dispvm`, the boot mode and the addresses stay at their defaults, and the
  reply names those the source had changed. Denied devices are copied through Qubes' add-only call,
  so the list only grows. No operator tag is copied. Whonix's `anon-vm` is carried forward, and
  `whonix-updatevm` onto a TemplateVM only, as a stock clone does.
- **Strip on create.** Every create removes every tag of qmcp's vocabulary the platform copied,
  puts on `ai-managed` and its slot badge (a spawn's is its caller's, a clone's its source's), the
  restricting badges first, reads them back, and rolls the qube back if they are not exact. A child that
  arrives held, blocked, without `mcp-ai`, or wearing another instance's badges is rolled back,
  never stripped. A spawn takes none of its template's tags but `anon-vm`.
- **What AI may operate, it may remove.** The lifecycle service removes, for the hub or a lead
  in its own slot, any qube that caller may operate, whoever created it: one the operator brought
  in, one migrated from 1.x and a disposable Qubes made itself from a qmcp disposable template
  included. Root in a qube already lets AI wipe it, so removing it adds no reach; a qube with no
  qrexec agent (one AI cannot run commands in) can be removed all the same, since removal is
  `qmcp-mgmt`'s Admin API call, not a command in the qube. It refuses a lead, by `qmcp-lead` or
  any slot's lead badge (the operator removes one: `qmcp project lead --remove`, or an accepted
  proposal), a qube wearing a model badge (`--model-qube none` first), and a qube waiting for
  review (held, or not yet), on strict reads; the refusals of operating stand
  (guarded, held, blocked, another instance's, outside a lead's slot), and so do qubesd's own (a
  running qube, one another qube builds on or uses, a template installed as a package). A qube
  the operator wants kept is guarded, or backed up.
- **The policy file is static and checked from `qmcp-mgmt`.** `qmcp-mgmt` cannot read dom0's policy
  directory. Through `policy.Get` `qmcp check` compares its file byte for byte with the release's,
  and through `policy.EvalSimple` it asks qrexec, for real qubes of each role, the 36 questions the
  file exists to answer (`policyread.CLAIMS`). A rule in an earlier file that decides one shows as
  a wrong answer; a role with no qube is a question not asked, and the check says which.
- **No exception text reaches a caller.** A service failure answers with a fixed phrase, which may
  name the caller's input, the reserved prefix or a qube in AI space; the exception's class goes to
  the audit log. (`qubes_run` returns a command's own output, from inside the qube.)
- **Fail closed when `qmcp-mgmt` is down.** While it is down, what
  the policy alone allows keeps working: the hub's commands (copies out included) and firewall
  writes in managed qubes, leads into their members, members' copies within their slot, and the
  dialogs. Everything through its services stops (creates, proposals, reads), and so does the
  restore check. It autostarts, and the hub's server reports a call with no answer as a refusal.
- **Every state change is on a log AI cannot read** (*Audit*). Commands, copies and firewall writes
  are decided by the policy alone and are not on it.

## Instances

One machine may run several **instances**, each with its own `qmcp-mgmt`, hub, tags, name prefix
and policy file. Separation between two groups of AI work that must not see each other is another
instance; there is no hidden project. The README's *A second instance* has the steps.

- **The default instance** keeps the names this file uses: the `ai-` prefix, `ai-managed`,
  `ai-dump`, the `qmcp-*` badges, `qmcp-use`, `mcp-control`, `qmcp-mgmt`, `qmcp-mgmt-tpl`,
  `30-qmcp.policy`.
- **Instance `N`** (lowercase letters and digits, a letter first, at most 8, never one of `ai qmcp
  mcp created disp audiovm guivm relayvm anon dm tpl hub whonix sdwdate`) puts every tag, every
  qmcp feature (`N-id`, `N-leaving`) and every AI qube name under `N-`,
  and names its qubes and file `qmcp-mgmt-N`, `qmcp-mgmt-tpl-N`, `mcp-control-N`,
  `30-qmcp-N.policy`; its default dump sinks are `<label>-dump-N` and `hub-dump-N`. The service
  names stay as they are.
- **A `qmcp-mgmt` learns its instance from its own name** (`qubesdb-read /name`), so one release serves
  every instance, each running it from its own template clone (`qmcp-mgmt-tpl-N`); a name whose N is no instance name, or no answer, refuses to load.
  The environment variable `QMCP_INSTANCE` overrides that name, for the tests only (`""` is the
  default instance); no unit or shell of a real `qmcp-mgmt` sets it, and a wrong value fails
  closed, since the policy names each instance's tags exactly.
  `dom0/qmcp/names.py` holds every name that follows the instance.
- **The hub's server finds its `qmcp-mgmt` the same way** (`mcp-control-N` calls `qmcp-mgmt-N`); a
  lead of instance N is started with `QUBES_MCP_MGMT=qmcp-mgmt-N`. A value that is no qube name gets
  the one opaque refusal, and every instance's policy refuses another instance's hub and leads.
- **Instance N's policy file** is the default one with the names swapped, rendered by
  `policy/instance.py` outside dom0, which refuses to finish while any rule still names a default.
- **What separates two instances** is Qubes' own defaults: dialogs for copy, open and clipboard,
  deny for the rest. Three shared tags, never renamed, close the gaps file order would leave: every
  `qmcp-mgmt` and its template wear `mcp-mgmt`, a held or blocked qube also wears `mcp-held`, every
  AI qube wears `mcp-ai`. Every file denies its own AI space and hub into `@tag:mcp-mgmt`,
  `@tag:mcp-held`, `@dispvm:@tag:mcp-ai` and `@dispvm:@tag:mcp-held` above its asks (N), so no file
  names another instance and the answer does not depend on which file sorts first.
- **One qube, one instance.** An instance refuses to adopt, build or clone on, use as a gateway, or
  take as a create's child a qube wearing another instance's badges, or `mcp-held` with no hold of
  its own; a service answers "another qmcp instance holds or reaches this qube". A qube outside both
  scopes may carry both use tags (a router both use). A qube in scope wearing any badge
  of another instance, its use tag included, fails `qmcp check`'s `instances` item.
- **What qmcp cannot see across instances.** The operator checks a new instance's name before its
  file goes in: no qube or tag may start with `N-`, and neither AI prefix may start with the other.

## Projects

Sixteen slots: **p00** holds the hub's own working qubes; **p01–p15** are projects. A project is
one **lead**, the qubes it creates (its **workers**), and optionally a **dump sink**. Its record, in
`/etc/qmcp/projects.json` (written by `qmcp project` and by accepted proposals, under a lock and by
atomic rename), holds what a tag cannot:

| Field | |
|---|---|
| label | 1–8 lowercase letters or digits, never one a command could read as a slot (`p03`) or keyword (`none`, `hub`). The project's names are `<prefix><label>-…` (`ai-osint-scraper`); the hub's are `<prefix>hub-…`, but its clone of a member is named inside that member's project. |
| lead | the lead's name, or none (the project keeps its workers; only the hub reaches them). |
| templates | what the lead may spawn from: templates and disposable templates in AI space. A template on one project's list only is that project's alone. |
| networks | where workers are born: enrolled gateways, or none; the first is the default. A network a member sits on cannot be taken off. |
| quota | the workers' disk, counted like the pool cap, which still applies. |
| dump | the dump sink's name, or none. |
| model / model_qube | the lead's remote endpoint `host:port`, or its self-hosted model qube; never both. |
| lead_firewall | the lead's firewall rules the operator accepted, as read back. |

A 1.x record copied in by hand loses its `anonymous`, `hidden`, `note` and `audit` at the next save;
until then `qmcp check` fails while a record holds `audit` `ram` or `off` and the install writes
to disk. A file that exists
but cannot be read or validated means no lead is recognised: every lead's call is refused.

The badges the policy routes on: `qmcp-proj-pNN` on a member; `qmcp-lead` and `qmcp-lead-pNN` on a
lead (no member or model badge); `qmcp-dump-pNN` with `ai-dump` on a sink, never in AI space;
`qmcp-model-pNN` on a model qube, one per project it serves. `qmcp-blocked` goes on a qube while it
is born, moved between slots, revoked or rejected: the policy refuses every call into and out of a
blocked qube but `qmcp-mgmt`'s own.

**A lead** calls nine of `qmcp-mgmt`'s eleven services: not the two proposal services. It
operates only its members, references only its approved templates
and worker networks, creates AppVMs and standalones inside its names, and disposables (named by Qubes; never a
disposable template), all inside its quota, on its project's networks; its own network is never inherited. Through
the policy it runs commands (`qubes.VMShell` as root, a copy between members included) and reads or
writes firewalls in its members, and copies files into them (B). Every other service call answers like a name that does not exist.

**Workers** call no qmcp service. Inside their slot they copy among themselves and into its sink
with no dialog; outside it they get the dialogs as the end of *The policy file* says. Commands in
another qube, TCP into one and the Admin API are refused (A2, D1, D3, D4).

**The hub** operates every project: its leads (it may clone one, never removes one, never writes a
lead's firewall) and its workers. Its own AppVMs and standalones join p00; its disposables join no
slot, because a disposable often opens hostile content and in p00 could drop files into the hub's
other qubes with no dialog. **A clone lands where its source is**, for the hub and a lead alike: a
clone of a p00 qube joins p00, a clone of a member joins that project (named inside it, counted in
its quota). A clone of a lead (it carries the lead's agent and credential), a template or a qube in
no slot joins no slot. Taking a project's qube into p00 is the operator's move. Templates join no
slot.

**A standalone** is a worker, lead or hub qube with its own copy of a template's root, so what is
installed in it stays across restarts, and so does what a compromised agent leaves. A lead's worker
comes from an approved template, the hub's from any it may spawn from, a `--lead-class standalone`
lead from the TemplateVM given. Its root counts at the template root's full size against the pool
cap and, for a member, the quota (a lead the operator makes is checked against neither). A
standalone the operator built joins a project with `qmcp
project move`, which is the operator's approval of what it runs. Windows qubes are not supported.

### Creating a project

**Creating a project.** `qmcp project create`, or an accepted proposal, makes the lead fresh from a
template (an AppVM, or a standalone), as a clone of one of the hub's AppVMs or standalones that the
operator prepared as an agent, or by promoting one of those in place, shut down, keeping its network
(or losing it: no network moves) and its class. A fourth way is the operator's alone, never
proposable: `--lead-existing LEAD` re-enters a shut-down lead wearing `qmcp-lead` and one slot's
lead badge that no record holds (a 1.x project after migration); its members, its sink (with
`--dump`) and its model qube (with `--model-qube`) come back as they are, any other qube wearing the
slot's badges must lose them first, and a blocked lead is refused. A create takes the lowest free
slot no qube still badges; when none is clean it refuses and says, per slot, whether to re-enter a
1.x project or finish a delete. It refuses a label whose names a qube in `qmcp-mgmt`'s sight
already holds: that qube would sit in the project's names outside the project. One it cannot see
there is the create residual under *Residual risks*.

Every project command checks what it can before it changes anything, and holds the create lock and
the records' lock. The record is written once the lead is complete, so a lead is no principal
before; a model qube is set up after that, its badge last. Removing a lead takes its badges, then
its record, then the qube, and touches the recorded lead only while it wears the slot's lead badge;
the workers stay. `qmcp-lead-pNN` alone gives exec into the members, so it is added last and
removed first.

### Deleting a project

**Deleting a project** removes the lead and every member, keeps the dump sink (taking off its badge
and `qmcp-birth`, so it leaves `qmcp-mgmt`'s sight) and the model qube without the slot's badge, and
strips every badge of the slot before the slot is reused. A badged qube that is also another slot's
member, a template, a gateway, a model qube, a guarded qube, a sink or the hub keeps everything but
the slot's badges; one whose tags or class do not read is left, and the slot stays in use until a
run reads it. The plan printed first names what is removed, kept and stripped; a member made after
it is removed too. `--yes` again finishes a delete that stopped part-way; `--sink-removed` one whose
sink the operator removed. A slot with no record whose lead still wears its badges gets a warning
that it looks like a 1.x project to re-enter.

### Moving a qube

**Moving a qube** (`qmcp project move`) into a project needs it on no network, one of the project's
networks or one of that slot's proxies (p00 checks none). A move across project slots needs `--yes`
and a shut-down qube: it is blocked, must read Halted for 10 s, gets its new badges, and the block
comes off last. A lead, a model qube (but to no slot), a blocked or held qube, and a proxy with
clients that would change slot are refused.

### Gateways and firewalls

**Gateways and firewalls.** A Qubes firewall rule filters only the qube it is set on and is carried
out by the qube directly above it. So every networked qube in AI space but gateways and proxies sits
directly on an enrolled gateway: one plain router per kind of network (clearnet, Tor, a proxy, a
VPN), each in front of the qube that kind uses for the operator's own work. A tagged qube counts as
a gateway only while it qualifies (`qmcp gateway list` and `qmcp check` name why not): it provides
network; it is not the hub, a proxy, a sink, a lead or a member, held, or another instance's;
inside AI space it is guarded; it carries Qubes' `qubes-firewall` marker (its own, else its
template's); and its template chain is neither the hub's to manage nor another instance's. The
marker is not proof: `sys-whonix` carries it and applies none of its clients' rules, since Whonix
hands their traffic to Tor (measured, Qubes 4.3.1 with Whonix 18), so a Whonix gateway
(`anon-gateway`) is refused. The ceiling for all AI of one kind is that router's own rules, carried
out by the qube above it; behind `sys-whonix` they have no effect, so a Tor limit belongs inside the
router. Inside the ceiling the hub and a lead both write a worker's rules; the last writer wins. An
enrolled gateway that stops qualifying is refused for new qubes and fails `qmcp check`.

**A lead's own rules are the operator's.** `qmcp-mgmt` writes them when the lead is made, from its
model endpoint ("model endpoint only": the endpoint, and DNS when it is a host name), after
`qmcp-lead` (which bars the hub's writes) and before `qmcp-lead-pNN`; and again only when the
operator changes them (`qmcp project firewall`, or an accepted proposal). The policy denies the hub
any write to a lead's firewall (A8), and a lead cannot write its own. `qmcp project firewall NAME`
shows the accepted rules beside the live ones; `qmcp check` does not compare them. A lead's rules do not limit its workers,
which do not route through it. No qube's network ever moves, only clears; a project gets a lead on
another network only by a new lead.

**Network at birth.** For a lead, its project's networks decide: a spawn from a TemplateVM is born
on the first or another listed one, and a clone source or disposable template must already be on a
listed one (or none). For the hub, a clone source or disposable template decides: the child gets
its netvm, refused unless that is an enrolled gateway that qualifies, a proxy of the slot, or none.
A TemplateVM never decides, because its netvm is an update path: the child gets the **birth egress**
(`qmcp settings set --birth-egress QUBE`, an enrolled gateway that qualifies), or is refused ("no
birth egress is set: the operator sets one (qmcp settings set --birth-egress), or ask for netvm
null"). A spawn may always ask for `netvm: null`, or name a proxy of its slot. The network is worked
out again under the create lock, and a create whose network changed meanwhile is refused.

### Project proxies

**Project proxies.** A project, or p00, may have qubes that provide network to its own members: a
VPN or SOCKS client, an intercepting proxy, an internal network. AI spawns one (an AppVM or
StandaloneVM with `provides_network: true`); the operator makes a managed qube one with `qmcp
project move QUBE TARGET --proxy`. `qmcp-mgmt` puts on `qmcp-proxy` with the slot's badges and sets
`provides_network` last; no service sets it on an existing qube, and a proxy is never cloned. A
proxy serves its own slot's members only and is no lead, model qube, gateway, disposable or
template. It sits on an enrolled gateway its slot may use (the project's list; for p00 any enrolled
gateway that qualifies, since enrolling a router is the operator's word that AI may use it and the
router's rules stay the ceiling), on another proxy of its slot (at most 16 deep), or on none. It is
managed like any member: AI has root in it, so the rules of qubes behind it are advisory (two `nft`
commands lift them, measured on Qubes 4.3.2), and so are a lower proxy's in a chain. What bounds a
chain is its topmost proxy's rules, carried out by the gateway above it: over IPv4 they held one and
two hops down, and a proxy that stopped translating cut its clients off (IPv6 not measured). qubesd
refuses a loop, a netvm that provides no network, and turning a proxy off under a client. A qube is
born on a proxy only when the spawn names one of its slot's (any other name answers as missing) or
a clone's source sits on one. `qmcp check` fails on any proxy breaking these rules or serving
another slot or a lead. A proxy that serves anyone neither moves out of its slot nor is revoked;
its clients move only within its slot; a revoke of one that serves no one clears its network first; a delete removes clients
before proxies. The badge exempts a qube from being a gateway only in the form `qmcp-mgmt` makes.
A held or blocked proxy serves no new qube, and the lifecycle service starts no qube behind one
(an exec or copy into a halted client still does: residual risks).

### Model qubes

**Model qubes.** A lead may use a self-hosted model: a **model qube**, guarded and with no network,
which the lead reaches on port 11434 through `qubes.ConnectTCP` (A6; `qvm-connect-tcp
11434:<model qube>:11434` in the lead, reaching Ollama's default 127.0.0.1:11434 in the qube). Such
a lead has no network. Everything else, the hub included, reaches a model qube only by the
operator's dialog. The hub sets one up while it is managed (in p00); then `qmcp project firewall
NAME --model-qube QUBE` (or `--model-qube` on `project create` and `project lead`) does the rest, in
the order that fails toward less authority: the slot's model badge off any other qube, the lead's
network off, the qube out of p00, its network off, guarded, killed if it runs (unless it already is
a guarded model qube in use), the record, and last the model badge. A power state that does not read
is never halted, and a failed kill stops before the record. It refuses a qube outside AI space
(guard it first), a template, a gateway, the hub, a sink, a lead, any project's member, a held
qube, and one whose template the hub manages. `--model-qube none` takes it away; a project with a
model qube refuses `--rule` and `--accept-current`. Un-guarding one for changes (`qmcp manage`)
makes `qmcp check` warn until it is guarded again, and a model qube with a network fails it. One
model qube may serve several projects, one badge each, and that is a path between them (residual
risks); the command and the window say so.

### Dump sinks

**Dump sinks.** A dump sink is an offline drop box outside AI space: a fresh AppVM on Qubes'
default template, with no network, from `qmcp project dump LABEL [--name NAME]` (default
`<label>-dump`, p00's `hub-dump`) or `project create --dump`. It wears `ai-dump` and the slot's dump
badge and keeps the `qmcp-birth` and `mcp-ai` qubesd put on it, so `qmcp-mgmt` sees it but may only
take off the dump badge and `qmcp-birth` (M1b). The slot's members copy into it with no dialog (B);
other copies into it, and opening a file or URL there, take the operator's dialog; nothing runs in
it, uses qmcp's copy from it or writes its firewall (A5). Back into AI space it gets only the
dialogs. Only the operator takes anything out or removes it. It is never held, never labelled, and
never a model qube or gateway. A create that fails part-way leaves a qube wearing only `ai-dump` and
`mcp-ai`, which the command names and `qmcp check` lists.

## Proposals

The hub asks for what only the operator may do by **submitting a proposal**
(`qmcp.SubmitProposal`): the options of one `qmcp` command, never a plan or a list of commands. A
proposal names a project by its label, never by its slot: by the time the operator accepts, a slot
can hold another project. Seven kinds:

| Type | The command it is the options of |
|---|---|
| `project-create` | `qmcp project create`: the label, where the lead comes from (`template`, `clone` or `promote`) and, from a template, whether it is a standalone, its network, name and model (an endpoint or a model qube), more approved templates, the worker networks, the quota, a dump sink or not |
| `project-edit` | `qmcp project edit`, as changes: templates and worker networks to add or remove, a new default network, a new quota |
| `project-lead` | `qmcp project lead`: remove the lead, or a new one (a standalone or not, with its model: an endpoint, a model qube or none), saying whether the old lead stays as a worker or is removed (no default), and whether a kept old lead's network joins the worker networks |
| `project-firewall` | `qmcp project firewall`: a new model endpoint for the lead (its firewall becomes that endpoint, and DNS for a host name), a model qube or none, or exactly these rules |
| `project-delete` | `qmcp project delete --yes` |
| `qube-manage` | `qmcp manage`: a qube to bring into AI space, or a guarded one to take out of the guarded state, with no time limit. A qube outside `qmcp-mgmt`'s scope needs `qmcp-adopt` from the operator in dom0 first. Accepting refuses a template that a qube the hub does not operate is built on, or whose dependants cannot be read; the operator's own `qmcp manage` takes it |
| `qube-revoke` | `qmcp revoke`: a qube to take out of AI space and out of any slot, killed if it runs unless `shutdown` is false. Accepting refuses the lead a record names, a qube outside AI space, and `shutdown` false for a qube the hub could run commands in |

So the hub cannot itself create, change or delete a project, add a dump sink (it asks for one
with a new project, or in the chat; `qmcp project dump` is the operator's), change or remove a
lead or its firewall or model, bring a qube into AI space or out of the
guarded state, or take one out of AI space.

```mermaid
sequenceDiagram
    participant H as mcp-control (hub)
    participant M as qmcp-mgmt
    participant D as dom0 notifications
    actor O as You

    H->>M: qmcp.SubmitProposal (a qmcp command's options)
    Note over M: shape checked, stored, no qube touched.<br/>At most 10 pending; each expires after 7 days
    M->>D: notification, fixed text (Qubes names the sender)
    O->>M: the window, or qmcp proposal show ID
    Note over O,M: what accepting does now, and why a second tick is needed
    alt accept
        O->>M: qmcp proposal accept ID --sha256 FINGERPRINT [--yes TICK]
        Note over M: refused if the stored proposal is not the one shown;<br/>runs that command's own code as you, audit line
    else reject
        O->>M: qmcp proposal reject ID
    end
    H->>M: qmcp.ProposalStatus
    M-->>H: pending, accepted, rejected, expired or failed, nothing more<br/>(pending while an accept runs)
```

- **Submitting checks the shape only.** `qmcp-mgmt` looks no qube up, so submitting is no oracle
  over names outside AI space; once the operator accepts, `accepted` or `failed` tells the hub
  whether the names it used exist. `qmcp-mgmt` stores its own normalised copy, canonical JSON in
  `/var/lib/qmcp/proposals/`, and the copy's sha256 is the proposal's fingerprint. A title of 1–100
  printable ASCII characters goes with it; the window shows it labelled as written by AI. At most
  10 may be pending; each expires after 7 days (or at once when it reads as submitted more than 5
  minutes ahead of `qmcp-mgmt`'s clock), judged whenever the store is read, with no timer.
- **The operator is told** by a desktop notification from `qmcp-mgmt` with fixed text ("Proposal N
  from the hub is waiting in the qubes-mcp window."), never the hub's words: notification servers
  render markup and links. It uses `notify-send` or else `gdbus`, with Qubes'
  `qubes-notification-agent`, in `qmcp-mgmt-tpl`. It is best-effort: a submit never fails because
  no notification could be shown.
- **Accepting runs that command's own code**, with the operator's authority: `qmcp proposal accept
  N --sha256 F`, which the window runs with the fingerprint it showed. A stored file that no longer
  hashes to `F` is refused, so what the operator read is what runs. The command checks what it can
  before it changes anything, against the fleet as it is then, changes in the order that fails
  toward less authority, undoes what it can (a create that fails is undone), and reports any
  partial step. A removed qube cannot be put back: a lead change whose new lead fails after the old
  one was removed leaves the project without a lead, which is safe, and the report says so. Its
  outcome closes the proposal: `accepted`, or `failed` with the report. A refusal before the
  command runs (another fingerprint, the second tick not given, unreadable records) changes
  nothing, and the proposal stays pending. An edit applies to the record as it
  is at accept and changes only the entries it names.
- **The second tick.** `qmcp proposal show` computes, against the fleet as it is, why a proposal
  needs more than one click:
  - any removal: deleting a project, removing a lead, replacing one without keeping the old;
  - a network no qube in AI space uses today and no project lists (the hub's own network is out of
    `qmcp-mgmt`'s sight and never counts);
  - promoting one of the hub's qubes into a lead;
  - a quota that would make the projects' quotas add up to more than the pool cap, or a pool cap
    that cannot be read;
  - a model endpoint no project uses today, or a lead change that gives the project another one;
  - every change to a lead's firewall, shown as the old model and the accepted and live rules
    beside the new ones;
  - anything that makes a qube a model qube or takes one away, naming any other project it serves;
  - every `qube-manage` and `qube-revoke`, with what each would do to that qube now: that qmcp
    cannot see devices, so a qube holding a PCI device gives the hub root over it; for a template,
    the qubes `qmcp-mgmt` can see built on it, and that it cannot see the operator's own.

  A failed read never makes a removal one click. `accept` computes the reasons again while it holds
  the project commands' locks. `show` gives a tick, the digest of exactly those reasons, and
  `accept` refuses without `--yes TICK` while there are any, and with a tick given for other
  reasons.
- **The hub learns a state word**: pending, accepted, rejected, expired or failed, with its own
  stored proposal (`qmcp.ProposalStatus`). Never the command's report or a reason: the report holds
  exception classes and the operator's view of the fleet. While an accept's command runs the hub
  reads `pending` (the operator sees `accepting`).
- **A proposal whose command may have run is never pending again once its accept has ended.** An
  accept marks the proposal before its command runs and holds the mark locked until the decision is
  written; a mark that outlives its accept (`qmcp-mgmt` stopped part-way) reads as `failed`, and so
  does a decision file that does not parse. `qmcp check` warns about them until the operator reads
  them (`qmcp proposal show N`) and closes them (`qmcp proposal reject N`).
- **Locks.** `/run/qmcp/state/proposals.lock` serialises the store for the moment it takes to check
  and mark a proposal; an accept takes the project commands' locks first and holds them through its
  command (an install only until the proposal is marked), and lets the store's go once the proposal
  is marked, so a submit never waits on a running command.

## Concurrency: authority is checked when the work is done

The locks live under `/run/qmcp/` and are gone at every restart of `qmcp-mgmt`. The code is in
`dom0/qmcp/core.py`, `budget.py`, `fleet.py` and `restored.py`.

| Lock | What it serialises |
|---|---|
| the create lock (`state/create.lock`, 120 s wait) | every create, from the disk-budget check through the create, and every project command and settings change; a create checks its caller, template or source, name and network again once it holds it |
| one lock per qube (`qubes/`) | the services that operate a qube (lifecycle, property, feature, a clone for its source) with the operator's commands on it (`manage`, `guard`, `revoke`, `project move`, a model qube, a lead's promotion, removal or change, a delete) and the restore check's hold, accept and reject. A service takes it only once the qube resolves, so a name the caller cannot see never waits and contention tells it nothing; it then checks the caller and the qube again. Waits: a service 30 s, an operator command 60 s |
| a caller's acting lock (`calls/<caller>.acting`) | shared by every state-changing call of that caller from its re-check to its reply; a lead's removal, change or project delete takes it exclusively before a badge comes off, so the lead's calls already past their check finish first and later ones are refused |
- A service reads its request before it checks the caller, so a lead removed while its request is
  arriving is refused.
- Qube locks, the create lock and the acting locks are taken through a turnstile: a service passes
  straight through; an operator's command and the restore check wait in it, so a busy hub cannot
  hold a lock off the operator for longer than its own calls in flight take.
- A command that grants authority refuses when the lock stays held past its wait. `guard`,
  `revoke` and a lead's demotion go on without it, then wait for the lock again, so the
  calls that were in flight have finished and no new one gets past its check, and make their effect
  hold (a revoke or demotion kills again what such a call started). `qmcp revoke` of a proxy
  whose project locks cannot be had (a create holding the create lock past its wait) blocks,
  guards and kills it, and says to run the revoke again. Removing a lead and deleting a project
  are refused in that case; creates measured 5 to 24 s against the 120 s wait.
- The restore check's hold goes on without a qube's lock after 2 s, and once every qube is held
  waits up to 5 s more and reads each hold back.
- Whenever qmcp removes a qube it removes that qube's lock files; each pass removes the free lock
  files of every name qubesd no longer lists, and a lock file of a removed qube grants nothing.
- The drain covers `qmcp-mgmt`'s services only: commands a lead runs in its members and its
  firewall writes go through the policy and reach no qmcp code, and a command it started in a
  member runs on after the lead is gone.

## The services

### In `qmcp-mgmt`

Each is the same shim (`dom0/rpc/qmcp-service`), installed under its name and dispatching to
`dom0/qmcp/services.py`. Every call runs one funnel (`core.py`): the caller holds one of its
concurrency slots (the hub 8; a lead 4, and all leads together 16, from a pool separate from the
hub's, so no lead can lock the hub out), sends at most 64 KiB within 15 s (refused before it is
parsed, and before the caller is known to be a principal, so it is not logged), must then be a
principal, and gets exactly one JSON reply. With all 8 hub calls and 16 lead calls held,
`qmcp-mgmt` used 457 of 1321 MiB, and a ninth hub call and a lead's fifth were refused (measured
on Qubes 4.3).

For a lead, "AI space" below means its project: its members, plus its approved templates and
worker networks where they are read or referenced.

| Service | What it does |
|---|---|
| `qmcp.ListAIManagedQubes` | AI space: name, class, label, template (redacted if out of scope), power state, `guarded`, `slot` and `lead`. A qube whose tags or class cannot be read is left out; a label or template that cannot be read is `<unreadable>`, a power state `NA` or `unknown`. |
| `qmcp.GetPropertyAIManaged` | One property of a managed or guarded qube: only properties qubesd lists, and `power_state` and `tags`. References out of scope are redacted, and so are the netvm's addresses when the netvm is out of scope; an enrolled gateway is named (for a lead, one of its worker networks); `tags` is filtered to `ai-managed` and `qmcp-guarded`, and refused when it cannot be read. |
| `qmcp.SetPropertyAIManaged` | `label`, `memory`, `maxmem`, `vcpus`, and `netvm` only to null. Everything else is the operator's. |
| `qmcp.SetFeatureAIManaged` | Allowlist: `service.*`, `vm-config.*`, `menu-items`, `default-menu-items`. Every other key, including any a future Qubes adds, is the operator's. |
| `qmcp.LifecycleAIManaged` | start, shutdown, kill, pause, unpause, remove. Remove is a real remove, under *What AI may operate, it may remove*. A start or unpause reads the block again right before it acts. |
| `qmcp.SpawnAIManagedQube` | The hub: an AppVM, StandaloneVM or DispVMTemplate from a TemplateVM in AI space (managed or guarded), never a template that provides network. A lead: AppVMs and StandaloneVMs from its approved templates. With `provides_network: true` an AppVM or StandaloneVM is born as its slot's project proxy. There is no named DispVM: `admin.vm.Create.DispVM` would take any disposable template, the operator's too. |
| `qmcp.CloneAIManagedQube` | Clone a managed qube, templates and standalones included; the clone lands where its source is. A guarded source is refused: a clone is a managed, editable copy of everything in it. The template a clone is built on is checked (not blocked, not held, not another instance's, for a lead on its approved list), and the source, that template and the project it lands in are read again under the create lock and the source's own lock. |
| `qmcp.SpawnDisposableAIManaged` | A disposable from a managed or guarded disposable template, through Qubes' `admin.vm.CreateDisposable`, born managed; its network is set explicitly to the one the template gives and read back. `keep: true` turns its `auto_cleanup` off before its stamp, so it outlives one run (Qubes names it `dispNNNN`). Uses Qubes 4.3's preloaded disposables when the template has `preload-dispvm-max`. |
| `qmcp.GetPoolStats` | `ai_managed_bytes_used`, `_cap` and `_headroom`, and `name_prefix` (the hub's `ai-hub-`, a lead's `ai-<label>-`). For the hub: AI space against the pool cap, the reserved prefix, every project's record (slot, label, lead, templates, worker networks, quota, disk used, whether it has a dump sink, never the sink's name; a recorded name that left AI space reads `<out-of-scope>` unless it is an enrolled gateway; null when the records cannot be read), each project's model or model qube, and every enrolled gateway by name, whether it qualifies or not (null when enrolment cannot be read), and the birth egress while it qualifies (else null). For a lead: its workers against its quota, its label, approved templates, worker networks, dump sink and model (`model`, or `model_qube` with `model_port` 11434, redacted once the model qube leaves AI space). A lead never sees the fleet's figures. |
| `qmcp.SubmitProposal` | The hub only. Stores a proposal after checking its shape; touches no qube. |
| `qmcp.ProposalStatus` | The hub only. Its proposals' states, newest first; with `id`, one of them with its stored copy. |

**Creates.** A name says which slot holds the qube: the hub's lies inside the reserved prefix
(`/etc/qmcp/name-prefix`, default `ai-`; instance N's `N-`) followed by `hub-` (`ai-hub-browser`),
and a lead's inside its project's (`ai-<label>-`). The prefix file is an operator setting written
by hand in `qmcp-mgmt` (no command or form writes it; 1 to 16 letters, digits or dashes, no dash first, and an
absent or malformed file is the default), read on every create. Set it before the first create: a
later change leaves the AI qubes already made outside the new space (still operated, by their
badges, but no longer named in it), and two instances' prefixes must never start with each
other. `hub` is never a project's label, so no two
spaces overlap. A name is judged on its shape alone, before anything is looked up, so a create is no
oracle over names outside the caller's space. One exception: the hub's clone of a project's member
is named inside that project's space, judged once the source is resolved; the hub can list that
project, so a collision there tells it nothing new. Inside the space a create names into, a name
taken by a qube the caller may see answers "already exists". A name taken by any other qube answers
what qubesd's refusal of a taken name gives ("create failed", "clone failed"), whether `qmcp-mgmt`
sees that qube or not. The name is judged after every check that does not need the create lock, so a
refused network or template answers the same whatever the name, and again under the lock, right
before the create. A name taken by a qube the caller cannot see is refused only there, after the
checks made under the lock (quota, pool cap, the template or source read again), as qubesd's own
refusal would be. So one real create tells a caller whether a name in its space is taken by a qube it cannot see
(residual risks). A create call that fails is never cleaned up by name: qubesd cleans up its own
failures, and a qube someone else made under that name meanwhile is left alone. A create that
succeeds but cannot be finished is rolled back, except a failed `private` resize, which keeps the
qube and says so (`warning: private_resize_failed`). Spawn, clone and disposable set the new qube's
network explicitly (and `default_dispvm`) and read it back before it is labelled or
stamped, so nothing follows a global default; a qube whose network cannot be proven is rolled back
before the call returns. `qmcp check` fails "AI networks" on any AI qube (gateways aside) whose
network is neither an enrolled gateway nor a proxy, one the operator set to follow Qubes' default
included.

**Disk budget.** The sum of every AI-space qube's `private` volume, plus `root` for TemplateVMs and
StandaloneVMs, is capped by `/etc/qmcp/pool-cap` ("pool cap exceeded"); one qube's requested
`private` by `/etc/qmcp/private-cap`; a project's workers by its quota ("project quota exceeded"),
on top. Sizes count as provisioned; volatile volumes and an AppVM's changes to its template's root
are not counted. All are read again on every call. A volume that cannot be read refuses the create
rather than counting as empty. Without a pool cap every create is refused; without a private cap,
any create that asks for a `private` size.

### In the other AI qubes: none

A command runs through Qubes' own `qubes.VMShell` as root (`user=root` in the policy). The
caller (`qubes_mcp/qrexec.py`, `shell_line` and `call_shell`) sends one line, then the command's
stdin. The line's first word is `exec`: the shell reading the stream is replaced by a `bash -c`
whose script is fixed and whose arguments are the argv, so the stdin that follows is the command's
and never runs as shell, whatever fails in the script. The script runs the argv under `timeout -s
KILL --kill-after=5 N`, with its stdout and stderr in files in a fresh directory of the qube's
`/tmp`, prints them once the command ends, and ends stdout with `__qmcp_end RC K`, where `K` is 1
when the command was killed at its timeout (exit 137 at or past it, timed on `/proc/uptime`). A
qube whose `timeout` is not GNU coreutils' (busybox's takes no `--kill-after`), or that cannot
make the directory, starts nothing and gets `K` = `n`, which the caller answers with that reason.
A 137 when `/proc/uptime` did not read gets `K` = `?`, which the caller answers as an end whose
cause is unknown. An argv the qube's exec could not take (a word of 128 KiB or more, or over 1 MiB
in all with the script, where Linux's usual limit is 2 MiB with the environment) is refused before any
call with "command too large": sent, the exec would fail with no marker. A process that left the command's group (`setsid`) survives
the timeout and holds no pipe of the call. A reply without that marker (a refusal, a qube that
does not exist, a wrapper cut short) is the opaque refusal. The caller keeps its 16 MiB cap over
stdout and stderr together, its qube-name check, and the reply `{ok, rc, stdout, stderr}`; a
command that cannot be started is its own rc (127 when it is not found) with the reason on
stderr. A file copy is `qvm-copy-to-vm -- TARGET PATH` run this way in the source qube (the `--` keeps a
target that looks like an option a name): its
`qubes.Filecopy` is decided by the policy, with no dialog inside a slot (B), refused into a held or
blocked qube, `qmcp-mgmt`, its template, dom0 or Qubes' bare `@dispvm`, and the operator's dialog
anywhere else, the hub, a lead and a guarded qube included. The hub runs commands in any managed
qube that is not held or blocked (E2), a lead in its own members (B); `qmcp-mgmt` in none.

The server in the hub or a lead waits for a command for its timeout plus 30 s (its cap on any wait
is a day plus 60 s). A call with no answer by then says the work in the qube may have run, or may
still be running. A refused call, or one to a qube that does not exist, is answered at once, so
the reply tells the caller nothing about other names.

## The policy file

`policy/30-qmcp.policy`, first match wins across every file in `/etc/qubes/policy.d/` in name
order. The sources it names: `qmcp-mgmt` and the hub (`mcp-control`) by name, the leads
(`@tag:qmcp-lead`, and `@tag:qmcp-lead-pNN` in their slot's lines), a slot's members
(`@tag:qmcp-proj-pNN`), AI space (`@tag:ai-managed`), the drop boxes (`@tag:ai-dump`), anonymous
workstations (`@tag:anon-vm`), and `@tag:qmcp-birth`, `@tag:qmcp-adopt` and `@tag:mcp-ai` in the
disposable and Whonix denies. A lead is in AI space, so the order matters. The sections, in file
order:

- **M. `qmcp-mgmt`'s Admin API, first,** so it can still read, hold and release a held or blocked
  qube.
  - M1: reads (state, properties, tags, features, volumes' list and info, firewall, notes, denied
    devices) on its scope, and all but notes and denied devices on the qubes tagged `qmcp-use`
    that are not TemplateVMs (an enrolled gateway); the qube list on dom0, and the event
    stream on dom0 with the empty argument only, both filtered per qube by these lines. No global
    property, no pool, no volume contents.
  - M1b: a dump sink is seen and never removed, started, run in or written, but for taking off its
    slot's dump badge and `qmcp-birth` (a project delete). A badge read of a sink that has left its
    sight is refused with no notice.
  - M2: writes on its scope: start, shutdown, kill, pause, unpause, remove; features (`*`, bounded
    by its code; Whonix's `whonix-gw` refused, set or removed); exactly the tags it may put on or
    take off; the 18 properties it may set (`label memory maxmem vcpus netvm template
    default_dispvm template_for_dispvms provides_network autostart include_in_backups default_user
    qrexec_timeout shutdown_timeout debug keyboard_layout stubdom_mem auto_cleanup`, but never a
    DispVM's `template`); firewall, notes and the add-only denied-device call; volume resize; a volume
    copy written only into a qube wearing `qmcp-birth`, read only from `ai-managed`, never from a
    guarded qube's private volume (a guarded StandaloneVM's root is readable, residual 4); never
    setting the feature `tag-created-vm-with`; creates of AppVMs, StandaloneVMs and TemplateVMs, in a pool, and `CreateDisposable` on a
    disposable template in scope. No volume outside the scope is ever copied. Never a named DispVM, `guivm`,
    `audiovm`, `management_dispvm`, `virt_mode`, the kernel and its command line, the boot mode or
    the addresses.
  - M3: `policy.Get` of its own file and `policy.EvalSimple`.
  - M4: its own boot services, clock and desktop notifications.
- **A. Hard denies, the dialog lines, and the leads' model lines above the guarded deny.**
  - A0: nothing reaches a blocked (`qmcp-blocked`) or held (`qmcp-quarantine`) qube, by any
    service, and one started reaches nothing, dom0's services included; their disposables are
    refused too. Their desktop notifications, clock requests and window-icon updates (`qubes.WindowIconUpdater`) are refused without
    Qubes' "Denied" notice.
  - A1: Qubes' bare `@dispvm` shortcut is closed for AI space, for a qube still being born or
    adopted, and for one that left scope still wearing `mcp-ai`; another rule refuses
    `@dispvm:@tag:ai-managed` from any source.
  - A2: none of Qubes' exec services (`VMRootShell`, `VMExec`, `VMExecGUI`) from AI space,
    whatever form the target takes; `qubes.VMShell`'s deny is D1, below the slots, since a lead runs
    commands in its members with it (B).
  - A3: AI space reaches the hub only by the operator's dialog: a copy, a clipboard paste, opening a
    file or URL, starting an app, reading an image (`qubes.GetImageRGBA`). An anonymous workstation's open or start
    is refused first, as Whonix's own file refuses it outside anonymous qubes. Everything else is
    refused.
  - A4: the same for a lead: dialogs only, from anywhere in AI space.
  - A5: a drop box reaches back into AI space only by those dialogs; nothing runs a command in a
    drop box or writes its firewall.
  - A9: a slot or model badge wrongly put on a management qube of any instance (`mcp-mgmt`, and
    this instance's two by name) or on a held or blocked qube of any instance (`mcp-held`) opens
    nothing: no `qubes.VMShell`, `qubes.Filecopy` or `qubes.ConnectTCP` from any qube, and no
    firewall call from AI space or a qube wearing `qmcp-lead`, above A6 and B, since qrexec cannot
    require `ai-managed` beside a badge. The firewall lines name those sources only, because
    another instance's `qmcp-mgmt` reads and writes its own held qubes' firewalls by its own file.
  - A6: a lead reaches its own slot's model qube through `qubes.ConnectTCP` on port 11434, one line
    per slot, below A3, A4 and a drop-box deny.
  - A8: the hub cannot write a lead's firewall (it may read it).
  - A7: the hub cannot run commands or write firewall rules in a qube wearing `qmcp-guarded` (it
    may read its firewall); from AI space only the dialogs reach one, and a lead
    its model qube (A6).
- **B. The project slots.** One block per slot. A lead runs commands (`qubes.VMShell` as root) and
  reads or writes the firewall in its own project's members, and copies files into them; members copy among
  themselves and into their slot's dump sink. p00 has only its members' copies. No line crosses a
  slot.
- **C. Leads to `qmcp-mgmt`:** nine of its eleven services.
- **D. The rest of AI space.**
  - D1: nobody else in AI space runs a shell (`qubes.VMShell`) in any qube.
  - D2: AI space talks to dom0 only for the services a qube needs to boot and report itself, its
    clock, and its desktop notifications (through `@default`); every other service addressed to
    dom0 is refused. The window-icon updater (`qubes.WindowIconUpdater`) stays refused with no notice.
  - D3: the Admin API (every method qubesd 4.3 registers, the two volume Import services) and the
    policy API are denied to AI space for every target, but a lead's firewall methods on its own
    members (B).
  - D4: no TCP connection from AI space into another qube, but a lead's into its model qube (A6).
  - D5: starting an app, reading an image, opening a file or URL and a clipboard paste into any
    other qube keep Qubes' own dialog from its default file.
  - D6: Whonix's gateway side never runs in AI space: its gateway and sdwdate services are refused
    from and to a qube wearing `ai-managed`, `qmcp-birth`, `qmcp-adopt` or `mcp-ai`, so a managed
    template that advertises `whonix-gw` gains nothing over the operator's workstations.
- **E1. The hub to `qmcp-mgmt`:** the eleven services.
- **N. Nothing else reaches `qmcp-mgmt` or `qmcp-mgmt-tpl`,** from any qube, by any service, dialogs
  included; and this instance's AI space and hub reach no qube wearing `mcp-mgmt` or `mcp-held` and
  no disposable of a template wearing `mcp-ai` or `mcp-held`, whichever instance it belongs to.
- **E2. The hub on AI space:** `qubes.VMShell` as root (a copy out is a command), and firewall
  reads and writes (writes and commands into a guarded qube, and writes to a lead's firewall,
  were refused in A).
- **M5. `qmcp-mgmt`'s catch-alls:** nothing else, to dom0 or to any qube: no `qubes.VMShell` or
  other command service into any qube, so `qmcp-mgmt` runs nothing in a qube. Its by-name badge reads
  are refused first with no "Denied" notice: a principal's request naming a qube outside the scope
  ends in one, so with the notice a principal could raise dom0 notices at will. Every other
  refused call of `qmcp-mgmt`'s keeps the notice.
- **F. Copies from AI space:** the operator's dialog, unless A, D2 or N refused them or B allowed
  them. qrexec turns a target that does not exist into `@default`, so the dialog reveals no names.
- **G. The hub's own operator UX:** its boot services (those stock Qubes allows every qube), clock,
  desktop notifications, the copy, open, clipboard, start-app and image dialogs to any qube, and
  USB attach through dialogs (`qubes.USB` to `sys-usb` included).
- **H. The hub's catch-alls:** everything else is refused.

So, outside a project slot, every service stock Qubes 4.3 answers with a dialog (a copy, a
clipboard paste, opening a file or URL, starting an app, reading an image) takes the operator's
dialog: into the hub, a lead or a guarded qube by this file's lines (A3, A4, A7), from a drop box
back into AI space (A5), into any other qube by Qubes' default policy (a copy by F). Still refused,
dialog or not: anything into or out of a held or blocked qube, every call into `qmcp-mgmt` or its
template but the hub's and the leads' services, Qubes' bare `@dispvm` shortcut from AI space, and
an anonymous workstation opening anything outside anonymous qubes (Whonix's own rule).

## The operator's command (`qmcp-mgmt`)

`qmcp` runs in `qmcp-mgmt` as its one user, in a terminal there or from dom0 (`qvm-run -p
qmcp-mgmt 'qmcp check'`); it refuses root. Every command that changes something leaves one audit
line as caller `operator` (command, names, options; a quota only as "set"); `restored accept --all`
one per qube. Reads, plans and dry runs leave none, nor does a command the argument parser refuses;
one its own checks refuse leaves a line with `ok` false. The README's sections show the commands in
use; this table is what each guarantees.

| Command | |
|---|---|
| `qmcp check [--json]` | The install and the fleet, one item each: the hub and its file; tags, gateways, AI networks, `default_dispvm`, instances, stray and 1.x badges (with what takes them off); the passes (the pass timer and service, the event daemon); work left part-way, inherited `qmcp-birth`, blocked qubes, restored qubes; the policy file byte for byte and its 36 questions; the proposal store, the caps, birth egress; the audit log and the RAM log: lost lines, counters, budgets, size, mode, retention and timer, a 1.x record's off-disk ask while the install writes disk, and files an earlier build left; the projects' records, proxies, networks, templates, quotas, model qubes, lead firewalls, leaderless projects, sinks, managed qubes in no slot. A read it could not make is an error. Exit 0 GREEN, 1 FAILED, 3 INCOMPLETE (also when the check cannot run); INCOMPLETE is not green. |
| `qmcp list [--all] [--json]` | AI space with state, class, template, network, power and slot; `--all` adds every other qube `qmcp-mgmt` sees. |
| `qmcp setup --pool-cap SIZE --private-cap SIZE` | Once: an empty `projects.json` (one there is kept), both caps, and last `/etc/qmcp/hub`. Until then the services refuse the hub; a second run is refused. |
| `qmcp settings [--json]` / `settings set [--pool-cap SIZE] [--private-cap SIZE] [--birth-egress QUBE\|none] [--audit-keep-days N\|off]` | The files the services read, the disk AI space uses, the version; a birth egress file that does not read shows `<unreadable>`. `set` runs under the create and records locks; a pool cap below what AI space holds, or a birth egress that is no qualifying gateway, is refused; keep-days 1 to 36500 or off. |
| `qmcp restored list [--json]` / `accept QUBE...\|--all` / `reject QUBE` | The held qubes and what their badges make them. `accept` writes the label, then lifts the hold. `reject` sets `qmcp-leaving` and puts `mcp-held`, `qmcp-blocked`, `qmcp-guarded` on, takes the other badges off (routed first), then the label and the hold, then under the create lock the block, marker, `qmcp-leaving` and scope tags, `ai-managed` last. The qube, `qmcp-guarded` and `mcp-ai` stay. |
| `qmcp manage QUBE` / `guard QUBE [--only-in-ai-space]` | The role actions; a qube outside the scope needs `qmcp-adopt` in dom0 first. Both refuse dom0, the hub, a sink, a held qube, another instance's, and a qube on a network AI may not use; `manage` also a gateway, a qube being revoked or rejected, a lead, a member not of its slot; `guard` a lead or member. A managed qube holding a PCI device gives the hub root over it. Guarding a managed model qube kills it. |
| `qmcp revoke QUBE [--no-shutdown] [--remove]` | Out of AI space and any slot: `qmcp-leaving`; `mcp-held`, `qmcp-blocked`, `qmcp-guarded` on; a proxy's network off; other badges off; `default_dispvm` none; killed and read back (`--no-shutdown` leaves it running); then, under the create lock, the scope tags, `ai-managed` last. Refuses dom0, the hub, a sink, a recorded lead, a held qube (reject it), a qube outside scope. `--remove` kills it and removes it with its storage; it refuses first a qube outside AI space, a guarded or model qube, a qube a record names, and one another qube uses as template, disposable template, network, management, GUI or audio qube (or that does not read). |
| `qmcp gateway list [--json]` | Every `qmcp-use` qube that provides network: whether it qualifies and why not, its upstream, who uses it. |
| `qmcp project list [--json]` / `show NAME` / `create` / `edit` / `lead` / `firewall` / `dump` / `move` / `delete` | *Projects*. `create LABEL --network QUBE\|none --quota SIZE` with one lead source (`--lead-template T` [`--lead-class standalone`], `--lead-clone`, `--lead-promote`, `--lead-existing`), `--lead-name`, `--lead-netvm`, `--model HOST:PORT` (a networked lead needs it) or `--model-qube`, `--template`, `--dump`. `edit` replaces templates or networks, or the quota. `lead --remove`, or a new lead with `--keep-old` [`--add-old-network`]. `firewall [--json]` shows the model, accepted and live rules, or changes them (`--model`, `--model-qube QUBE\|none`, `--rule`, `--accept-current`); a write that does not read back is undone. `move QUBE TARGET [--yes] [--proxy]`. `delete NAME [--yes] [--sink-removed]`: the plan, then the delete. |
| `qmcp gate [--json]` | The pass: the lock sweep, the restore check. Exit 0, or 3 when the restore check could not run, a create held its lock, or a hold or a read failed. |
| `qmcp proposal list` / `show N` / `accept N --sha256 F [--yes TICK]` / `reject N` | *Proposals*. `reject` also closes one that is unreadable or whose accept never finished. |
| `qmcp audit tail [N] [--caller C]` / `rotate [--auto]` / `status [--json]` | *Audit*. `rotate` starts a new log whose first line names the file it continues; `status` is the window's gauge; `--path` reads another log. |
| `qmcp version` | The version. |

## The operator's window (`qmcp-mgmt`)

`qmcp-gui`, from `qmcp-mgmt`'s menu entry, is the `qmcp` command as a window: it runs that command
and nothing else, as the one user, and refuses to open as root. Each change is shown first in the
form that makes it (the command OK will run, or why OK is off) and again in its report. Tabs:
Qubes, Proposals, Gateways, Check, Audit, Settings. Where it names the management qube to act on,
it names this instance's.

- **Every text a widget shows is escaped.** Names, titles and reports come from qubes and AI;
  `tests/test_gui.py` fails on widget text that did not pass the escape helpers, and on any markup
  API in the window's code.
- **Every refresh runs the restore check first** (`qmcp gate --json`); when it cannot run, the
  refresh is incomplete and every change is off. Held qubes, and qubes whose tags, class or role do
  not read, are under Needs attention; held ones are accepted or rejected from their row, or all
  from the Check tab.
- **A proposal** is read with `qmcp proposal show`, its title labelled as written by AI, its
  second-tick reasons in red, and accepted with the fingerprint show gave.
- **OK runs the command.** A form refuses only what it cannot build into a command (a field
  missing or malformed) and a read that changed since it opened; everything else the command
  checks when OK runs it, and its refusal, in its own words, is the report.
- **Lead firewall forms** show the rules now and after; taking a lead's network for a model qube,
  or sharing a model qube, is said in red before OK.
- **The window cannot go stale.** Every operator-visible command and option is offered by a form or
  pane, or exempted with a reason in `dom0/qmcp/guimodel.py`; `tests/test_gui.py` fails otherwise.
  Exempt: `audit --path` and `--auto`, `restored accept --all` (Accept
  all names the qubes it showed, so a qube held since is never accepted unseen).

## Audit

- **What is logged.** Every call of a state-changing service (spawn, clone, disposable, property,
  feature, lifecycle, proposal submission) past the caller check and the caller's
  daily budget: caller, service, and the names, keys and options of the request. Every change
  command of the operator's. What the passes change: the restore check as caller `gate`, the
  hourly run as `rotate`. Accept and reject name the
  fingerprint. Never logged: a property's or feature's value, a quota, a proposal's title. The
  exception class of a failed change is logged; error texts are clipped (256 characters from a
  service, 4096 for any line). No service and no policy line exposes the log.
- **What is capped.** A refusal before the caller is known to be a principal is not logged. A
  principal's calls that changed nothing are logged up to 60 an hour; past that they are counted in
  `/run/qmcp/calls/<caller>.refused` (`qmcp check` warns until it is removed or a restart clears
  it), the first such call leaving one `qmcp.calls-capped` line. A failed create that made, or may
  have made, a qube is always logged. Each principal may log 20,000 lines a day for changes; past
  that its changes but kills are refused before they act and counted (one `qmcp.calls-capped`
  line), and kills still act, logged under the hourly cap. Each spends only its own share. Hours and
  days run on the clock since `qmcp-mgmt` booted, which nothing can set.
- **Where lines go.** One mode per install, `/etc/qmcp/audit-mode` (absent: `disk`): `disk` is
  `/var/log/qmcp/qmcp-audit.log` on the private volume; `ram` the RAM log under
  `/run/qmcp/audit`, gone at stop; `none` nothing. Every line goes there. A mode file that does
  not read counts as `ram` and fails `qmcp check`. Work whose lines must stay off disk runs in its
  own instance with mode `ram`, written in its `qmcp-mgmt` before `qmcp setup`, which logs the
  first line (README, *A second instance*). In mode none nothing is counted or capped.
- **Rotation and retention.** The hourly run rotates the disk log when its first line is from an
  earlier UTC day or it is past 32 MiB, and removes rotated logs older than keep-days
  (`/etc/qmcp/audit-keep-days`, default 90) by the time in their names, never by size, so a flood
  cannot push older records off. A setting that does not read removes nothing. Age is the
  wall clock's, which comes from Qubes' clock qube: AI space cannot set it, and a clock stepped
  ahead removes rotated logs early.
- **The RAM log** is bounded by the space `/run` has: at most the smaller of 64 MiB and half that
  filesystem, rotating at a thirty-second of it (2 MiB at most), applied after every RAM write and
  hourly, oldest rotated file first. The line recording a removal goes on that log. Every
  principal writes to that one log, so a flood within its budgets can push the oldest RAM lines
  past the bound; this is accepted.
- **What fails loudly.** A line that cannot be written is counted in `/var/lib/qmcp/audit-dropped`
  (`/run/qmcp/state/audit-dropped` only if that fails), which survives a restart; `qmcp check`
  fails until each marker is removed. It also fails while `qmcp-audit.timer` does not run, and
  warns, in mode disk, when the hub and every lead at full budget (about 400 bytes a line) for
  keep-days would not fit under `/var/log/qmcp`, and when removal is off. Beyond that, logging is
  best-effort: a failed write never changes what the caller sees or whether a command runs; a write
  cut short leaves a torn last line, and the next line starts a line of its own.
- **No hash chain.** A line carries no link to the one before it. `qmcp-mgmt`'s one user writes the
  log and could rewrite any chain over it, so a chain would show nothing a backup of `qmcp-mgmt`
  does not. Lines from earlier releases still carry `seq`, `prev` and `hash`; they read as any
  other line and nothing checks them.

## Install, update and migrate: the design facts

Every step, for install, update, a second instance, migrating from 1.2.x and uninstall, is in the
README. Three facts hold through all of them:

- **No qmcp code runs in dom0.** Every dom0 step is a stock Qubes, coreutils or awk command; qmcp's
  installer runs as root in `qmcp-mgmt-tpl` and refuses a template with passwordless root or
  without `python3-qubesadmin`.
- **A new qube enters the scope by `tag-created-vm-with`** = `qmcp-birth mcp-ai` on `qmcp-mgmt`
  (instance N: `N-birth mcp-ai`); `mcp-mgmt` goes on `qmcp-mgmt` and its template.
- **`custom-persist` on `qmcp-mgmt`** (dom0's `qvm-service`), so only the template's three bind
  directories survive a restart (residual risk 15).
- **The file and the qubes it names.** Every qube the file names (`qmcp-mgmt`, its template, the
  hub, `sys-usb`) exists before the file goes in, and the file goes before any of them is removed
  (residual risk 11); `qmcp check` fails until dom0's file is the release's.

## Tests

The command is in the README's *Tests*; it runs everything but `tests/test_gui.py`, which opens
real windows (run it once, or headless under broadway).

The suites run qmcp's code against a fake qubesd (`tests/fakequbes.py`); those written for 2.0 also
turn on a policy gate (`tests/policy_gate.py`) that asks qrexec's parser about every qubesd call, so
there a write the policy would refuse never lands. `tests/test_policy_v2.py` runs the policy matrix
on qrexec's real parser (`python3-qrexec`) beside upstream Qubes 4.3's default policy
(`tests/data/`), and again under a later file that allows nearly everything. `tests/instance_run.py` runs
the suites again as a second instance (all but `test_gui.py`, `test_doc_facts.py`, whose docs name the default instance, and
`test_policy_v2.py`, whose `TwoInstances` proves the instance's file beside the default). On a test machine,
`tests/seat_suite.py`, `redteam_suite.py` and `project_suite.py` run from the hub against a real
`qmcp-mgmt` (the last carries `lead_seat.py` into a lead) and report GREEN, FAILED or INCOMPLETE
(exit 0, 2, 3). `tests/GUI-CHECKLIST.md` is the click-through for a person. A deprecation warning
fails a run.

## Residual risks, accepted

**What a hostile or broken `qmcp-mgmt` can do.** `qmcp-mgmt` holds the Admin API grants for AI
space, so a compromise of it, or a bug in it, is bounded by the policy, not by its code:

1. **Network.** It can put any AI qube on any network-providing qube; the policy cannot see a
   property's value. Detected, not prevented: the README's *Checking qmcp-mgmt from dom0* gives a
   dom0 one-liner, stock `qvm-ls` and `awk` only, that lists every qube wearing `mcp-ai` (which
   `qmcp-mgmt` cannot take off) with its role, network and template, and every qube outside AI
   space that wears a slot, lead or model badge.
2. **Template.** It can create an AI qube from, or switch one to, any template, which then reads
   that template's installed software. A disposable template holds more: a disposable starts with
   a snapshot of its template's private volume, where the operator's browser profiles may sit. The
   policy closes that for every qube in scope: no named DispVM, a disposable only from a template
   in scope, a DispVM's template never switched, and no bare `@dispvm` from a qube wearing
   `ai-managed`, `qmcp-birth`, `qmcp-adopt` or `mcp-ai`. Detected, not prevented, by the same
   one-liner.
3. **Approvals can lie.** What the window shows the operator is `qmcp-mgmt`'s word, within items 1
   and 2 and AI space.
4. **AI space itself.** Everything in scope: create, remove, firewall, and every write section M
   grants. It runs no command in a qube (no `qubes.VMShell`, M5). A volume copy writes only into a
   qube wearing `qmcp-birth` (`admin.vm.volume.CloneTo`), which qubesd puts on a qube `qmcp-mgmt`
   creates and on a disposable of a template it created, and which `qmcp-mgmt` takes off as a
   create's last step; so a qube whose `qmcp-birth` came off is never overwritten in place. A
   hostile `qmcp-mgmt` can leave it on a qube it creates (a lead, or a template the operator later
   guards), which stays overwritable; the README's dom0 check lists every qube still wearing it.
   A copy reads only from AI space, never a guarded qube's private volume, but a guarded
   StandaloneVM's root (its whole system) is readable: qrexec cannot tell it from a guarded
   template's root, which a standalone spawn copies. qubesd checks a copy's source once, when the
   copy begins, and keeps that grant until qubesd restarts, so a `qmcp-mgmt` that began copies
   early can read a qube's volume after it was guarded or revoked; restarting qubesd (or dom0)
   after a guard or revoke ends that. It can still remove a qube in scope and create
   another under the same name, filled from managed qubes' volumes and wearing the badges it may
   put on: a guarded template no qube is built on, or a lead, comes back holding what the hub
   wrote, and runs it at its next start. The new qube has a new UUID, which the dom0 one-liner
   does not show; `qvm-ls --raw-data --fields NAME,UUID` read before and after does.
5. **Out of AI space.** It can take `ai-managed` off a qube, or copy a volume into a qube it then
   drops from scope. Such a qube keeps `mcp-ai`, so its bare `@dispvm` and Whonix's gateway side
   stay refused; one adopted and never given `mcp-ai` keeps neither, plus whatever slot, lead, dump
   or model badge it still wears, which the slot lines keep routing while it leaves every list
   `qmcp-mgmt` reads: a qube out of AI space still wearing a slot badge is root-reachable by that
   slot's lead, and copies into it stay dialog-free inside the slot. The policy closes this only
   where the target is a management qube or a held or blocked qube of any instance (A9): into one,
   no command, copy or TCP connection from any qube, and no firewall call from AI space or a qube
   wearing `qmcp-lead`, whatever badges either wears. A qube wearing a lead's slot badge with
   neither `ai-managed` nor `qmcp-lead` (which no order of `qmcp-mgmt`'s leaves) still reads and
   writes the firewall of a management qube, or another instance's held qube, that wears the
   slot's member badge. A slot badge left on a
   qube out of sight is one no list shows, so a delete that frees the slot cannot strip it, and a
   new project in that slot routes on it. The README's dom0 check lists such qubes.
6. **Features are `*`.** `boot-mode.kernelopts.*`, `no-default-kernelopts` and the `gui-*` keys (a
   full-screen window loses dom0's border) are bounded by `qmcp-mgmt`'s code alone.
7. **What it learns.** Through `policy.EvalSimple`, whether any qube exists, its tags and its type;
   through the properties it reads, the names of the network, template and default disposable
   template of a qube in scope or of an enrolled gateway.
8. **While it is down**, a restored qube routes on its badges until `qmcp-mgmt` holds it, and the
   operator's hand changes go unchecked.
9. **What it cannot do.** Change any qube outside its instance's three scope tags; put on or take
   off any tag but its own lists (so no other instance's badge, and no tag a stock file routes on
   but Whonix's `anon-vm` and, on a TemplateVM, `whonix-updatevm`, which it only puts on); set or
   remove `whonix-gw` or set `tag-created-vm-with`; read any qube outside the scope and its use
   tag (never a TemplateVM), or receive its events; read or copy any volume outside scope (but a
   copy begun while the qube was in scope, item 4); set `guivm`, `audiovm`, `kernel`,
   `kernelopts`, `virt_mode` or the boot mode; attach a device; reach dom0 beyond qubesd's Admin
   API, the policy API's two reads and its own boot services, clock and notifications.
10. **Templates' updates** go where Qubes' own `qubes.UpdatesProxy` rule sends them, usually
    `sys-net`; no line of qmcp's file decides it, and anything with root in a managed template, the
    hub included, has that HTTP proxy out past every enrolled gateway. This is the operator's Qubes
    configuration, as it is without qmcp (the README's *Updating* says how to route it). An
    instance whose only enrolled gateways anonymise is anonymous for its qubes' own networks only,
    unless the operator routes the updates too. `policy.EvalSimple` cannot see an `ask` rule for a request to `@default`, so `qmcp
    check` sees only an `allow` that gives a model qube the update proxy, and says so.
11. **Names.** A create takes any free name, so a line in any policy file that names a qube that
    does not exist yet is a grant for whoever creates that name. So each instance's named qubes
    exist before its file is copied in, and the file goes before any of them is removed.
12. **Shared resources.** The pool cap, the quotas and the memory and vCPU limits are `qmcp-mgmt`'s
    code; the policy lets it create in any pool, resize, start and set `memory`, `maxmem` and
    `vcpus` without bound, so it can fill the storage pool and the memory the operator's qubes use.
    Three hub qubes allocating without limit left dom0 and the operator's qubes working (qmemman
    kept dom0 at 4,080 MiB); filling the pool was not measured. A separate pool for AI space is the
    operator's mitigation.
13. **Notes and denied devices.** On every qube in scope it reads and writes notes (text qubesd
    sanitises for display), the operator's own notes on an adopted qube included, so a note on such
    a qube is not proof the operator wrote it; it can add denied devices, never lift one.
14. **A router's template another instance manages.** A gateway's template chain is judged only as
    far as `qmcp-mgmt` sees, so a router built on a template only another instance sees passes here
    while that instance's AI may edit what the router's firewall runs on. The operator checks it in
    dom0 (`qvm-ls --raw-data --fields NAME,TEMPLATE,TAGS`: no enrolled router's template wears
    another instance's `N-managed`).
15. **Persistence through data.** dom0 turns Qubes' `custom-persist` on for `qmcp-mgmt`, so a start
    runs nothing from `/rw/config` and keeps neither `/home` nor `/usr/local` (measured on 4.3, with
    a plant in each and the service off as the control); `qmcp-mgmt` cannot clear it, and
    `qmcp check` fails while it is off or while `/rw/config` holds code. What must persist cannot be
    reset this way: `/etc/qmcp`, `/var/lib/qmcp` (projects, caps, proposals) and `/var/log/qmcp`
    are `qmcp-mgmt`'s user's to write, so a compromise can leave records the next start acts on.
    That is the authority the items above already grant it, held over a restart.

**What the design leaves open whatever `qmcp-mgmt` does.**

- **The hub is a large target.** It operates all of AI space but guarded qubes, holds a model
  credential, and runs commands as root in every managed qube. What it cannot do is in the trust
  model and the proposal table; everything else it can. The dialogs bind what qubes do to each
  other, not what the hub carries: what it reads in one qube it operates it can write into another.
- **A template the hub manages is only as clean as the hub.** Every qube built on it runs what the
  hub put there, from its first start after the template shut down. Guard a template that must stay
  clean, and keep the hub, model qubes and gateways off templates the hub manages (`qmcp check` and
  the commands refuse the last two).
- **A guarded qube is not a clean one.** Guarding stops new calls; it does not remove what the hub
  left while the qube was managed. A model qube's kill ends processes, not files: what the
  hub left in `/home`, `/usr/local` or `/rw` (anywhere, in a StandaloneVM) stays, and whatever is
  set to start from there runs at its next start, normally when its lead first connects.
- **A disposable runs until someone shuts it down.** Nothing ends a disposable the hub or a lead
  started when the session or the server ends; it holds its memory until the agent or the operator
  shuts it down (`qvm-kill`, or `qubes_shutdown` with `force`), and then Qubes removes it (a
  kept one, `keep: true`, stays until it is removed). The
  memory limits bound how many (residual 12).
- **The dialogs are AI's to raise.** Any AI qube can raise the dialogs *The policy file* lists at
  any time; the operator closes them. Confirming one is the
  operator's grant for that one call, as in stock Qubes.
- **Behind a project proxy, AI carries out the firewall.** A qube's own rules behind a proxy are
  advisory; the bound is the topmost proxy's rules, carried out by the enrolled gateway above it.
  An exec or a copy into a halted qube behind a held or blocked proxy still starts it, and qubesd
  then starts the proxy.
- **A lead's firewall is an address list.** A Qubes firewall rule on a host name becomes that
  name's addresses, and a CDN serves many sites from one address and picks by the TLS name: through
  the address of a model endpoint on a shared CDN, unrelated sites answered. So a hijacked lead may
  reach any site on its endpoint's CDN, an attacker's included. The bound is an enrolled gateway
  that filters by name, or a self-hosted model qube.
- **A shared model qube is a path between projects.** Ollama's API has no login and lets any client
  create, copy and delete models, so a hijacked lead can change the model another project's lead
  uses, or pass it data. It is safe only behind an API filter that lets inference calls through and
  nothing else; qmcp ships none. One model qube per project needs no filter.
- **Projects share what the operator gives them.** One model-provider workspace or account per
  project keeps one project's lead from reading another's history there; approved templates are
  shared state.
- **A create inside the caller's own space tells whether a name is taken.** A name taken by a qube
  the caller cannot see answers "create failed" (or "clone failed"), where a free name creates the
  qube. Such a qube is one the operator named in the space, or one revoked after AI made it: a
  revoke keeps the name, and Qubes cannot rename a qube. It costs the caller one real create (its
  quota, an audit line, a qube the operator can see), and does not tell a qube `qmcp-mgmt` sees
  from one it does not. This is accepted: the operator who wants such a qube unseen gives it a
  name outside the space (in Qubes, a clone under the new name, then a remove of the old).
- **Some calls still tell a name exists.** For the hub: the outcome of an accepted proposal; a
  dialog service into a held or blocked qube, or into any instance's management qube or held qube,
  refused at once where a missing name gets the dialog; `@dispvm:<name>`, refused at once unless the
  name is a disposable template. A lead or worker learns the same of held, blocked and management
  qubes through its dialogs. A name outside the scope and a missing name cost a lead's service call
  about the same (medians 110.8 and 108.4 ms); at the qrexec level only `qmcp-mgmt` sees a
  difference.
- **The audit log's own limits.** In install mode `ram` the principals' lines can push the oldest
  RAM lines past the bound (*Audit*).
- **Covert channels between projects are not closed.** qmcp keeps its own shared state from adding
  wide ones. The pool cap carried about 0.18 bit/s between projects and the create lock's wait is
  another; under both sits the platform's own, about 5 to 7 bit/s through memory-bandwidth
  contention between two plain qubes, and the cache, CPU steal, qmemman, the storage pool and a
  shared netvm's queues are channels of the same kind. Qubes does not claim to prevent covert
  channels between qubes on one machine, and qmcp cannot close these.
- **Windows qubes, devices and USB.** Windows qubes are not supported. qmcp cannot see a qube's
  devices; the operator attaches them by hand, and a managed qube holding a PCI device gives the
  hub root over that device. AI may remove such a qube, and its PCI assignment goes with it; the
  operator assigns the device again.
- **A removal leaves nothing to revert.** After a wipe from inside a qube, the volume revision
  Qubes keeps from its last shutdown lets the operator revert it (`qvm-volume revert`) until the
  qube's next restart. A removal destroys that revision with the qube, so an AI's mistaken
  removal needs a backup. Against a hostile AI nothing more is lost: it controls the qube's power,
  and one restart after a wipe replaces the revision. Guard or back up a qube that must survive.

## Anti-goals (immutable)

- **No middleman between a principal and the decider.** Identity is the qrexec caller;
  `qmcp-mgmt` always sees the real caller, and nothing forwards a call on a principal's behalf.
- **No runtime writes to qrexec policy.** A static file, fixed slots. A bad policy file can stop all
  of qrexec.
- **No qmcp code in dom0.** dom0 holds the policy file and nothing else; the install is stock dom0
  commands.
- **No Admin API for AI space, and no tag writes by the hub.** The one exception in AI space is a
  project's lead, which may read and write the firewall of its own project's members and nothing
  else. The hub's direct Admin API calls are the firewall methods on AI-space qubes (writes only on
  managed ones that are not leads) and, behind the operator's dialog, USB attach and detach for
  itself and dom0's own USB list.
- **Never scope policy, ownership or any gate on `created-by-*` or `disp-created-by-*`.** qubesd
  stamps `created-by-` with the calling domain, so it cannot tell an AI-created qube from an
  operator-created one, and only dom0 can remove `created-by-qmcp-mgmt` (qubesd protects the tag
  from every other qube), so `qmcp-mgmt` itself could never let go of a revoked qube. Scope is tags.
- **No approval path outside qmcp's proposals.** The operator accepts in `qmcp-mgmt`'s window or
  terminal; Qubes' own `ask` dialogs are Qubes' confirmation, not a second path.
- **No AI root in templates by membership.** Templates, disposable templates, enrolled gateways and
  model qubes are never project members.
- **No third-party dependencies on the hub.** The server uses only Python's standard library.
- **No third-party SaaS or SSO.**
- **qmcp never depends on the operator's own notification tooling.**

## File layout

```
README.md, CHANGELOG.md, CLAUDE.md, OPEN_QUESTIONS.md, LICENSE, pyproject.toml
qubes_mcp/          the hub and the leads: server.py (MCP over stdio), tools.py (the 22
                    tools), qrexec.py (transport, finds qmcp-mgmt), cli.py, __main__.py
dom0/qmcp/          the library, which runs in qmcp-mgmt (the directory keeps its 1.x name):
                    names (the instance's names), core (the shared checks), services,
                    projects, proposals, gateways, firewall (a lead's), birth, budget, scope,
                    audit, fleet (check, roles, projects), restored (the restore
                    check), events (the event daemon),
                    policyread (the policy checks), opfiles (setup, settings), cli, and the
                    window: gui (GTK) over guimodel (what it decides, no GTK)
dom0/rpc/           qmcp-service, the one shim installed under every service name
dom0/bin/           qmcp, qmcp-gui, qmcp-events
policy/             30-qmcp.policy, and instance.py (renders instance N's file)
deploy/mgmt/        install-in-template.sh, the units and timers, tmpfiles, bind-dirs, the
                    desktop entry
tests/              the suites above, GUI-CHECKLIST.md; data/ holds the upstream policy
                    baseline, qubesd's method list, and the run and copy decisions the
                    shell lines must keep
```

## Versioning

Every release takes one version, one `CHANGELOG.md` entry and one tag. The version follows
semantic versioning for qmcp's consumers, the AI agents that call it and the operator:

- **Patch:** a fix, including a security fix that takes something away from AI space, even when it
  changes what an MCP tool allows.
- **Minor:** an addition, including a widening of what AI space or the hub may do, which the
  release notes name as such.
- **Major:** a change that breaks how AI space or the operator uses qmcp, for any reason but a fix:
  a tool, command, option or record removed or changed in shape, a refusal that is not a fix, or an
  update that needs the operator to act beyond the README's "Updating" steps.

The anti-goals never change, not even in a major.

## References

- Qubes Admin API: https://doc.qubes-os.org/en/latest/developer/services/admin-api.html
- Qrexec policy (R4.2+): https://forum.qubes-os.org/t/qrexec-policy-format-for-r4-2-and-r4-3/40407
- MCP specification: https://modelcontextprotocol.io/specification
