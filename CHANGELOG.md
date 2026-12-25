# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning is [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Development up to 0.9.0 was tracked as lettered **stages** (A … F3, G0, I-0 … I-6),
and 0.9.x as further stages. 0.9.17 replaced that design and deleted the
per-stage installers and suites; the stage names below are the record of what
each version shipped, and the git history keeps the code.

**Every commit ships a version.** One commit, one version, one entry here, one
tag. There is no accumulating "unreleased" pile: if a change is worth committing
it is worth saying what it changed, and a reader who has `0.9.7` installed can
tell exactly what `0.9.9` adds. Versions **0.9.1 … 0.9.9 were assigned
retroactively** on 2026-08-19 to commits that were already public — the history
itself is unchanged, because this project does not rewrite published history, so
those versions are a record laid over it rather than a rebase.

Up to 0.9.39, while the major version was `0`, a breaking change took a patch
bump and was labelled **BREAKING** in its entry, as SemVer allows for `0.y.z`.
From 1.0.0 the version says what an update asks of you; 1.0.0's entry says how, and 1.1.0's
entry amends it: from 1.1.0 a widening of what AI space or the hub may do is a minor, named as
such.

## [2.1.1] — 2026-12-25

A patch: source files move. Nothing `qmcp-mgmt`, the hub or a lead runs changes, and the policy
file is the same. Updating is the README's *Updating*, nothing more.

### Fixed

- The source directory of the library, the `qmcp` commands and the service shim was still called
  `dom0/`, its 1.x name, though since 2.0 none of it runs in dom0: a reader of the repository saw a
  `dom0/` full of code that dom0 never gets. It is `mgmt/` now, after the qube that runs it,
  `qmcp-mgmt`. The installer copies from there to the same installed paths as before. Entries below
  keep the old paths.
- `tests/test_dom0.py`, the library's suite, is `tests/test_library.py` for the same reason.

## [2.1.0] — 2026-12-25

A minor: `qmcp check` gains an item. Updating needs one dom0 command before the restart (README,
*Coming from 2.0?*), and the policy file changes. Nothing AI space or the hub may do widens; two
hub services to dom0 go.

### Added

- `qmcp check` has a *persistence* item. It fails while Qubes' `custom-persist` service is off for
  `qmcp-mgmt`, and names what in `/rw/config` a start would run or bind if the service were off:
  an `rc.local` with a command in it or an interpreter line other than `#!/bin/sh` or `#!/bin/bash`
  (the stock one is comments only), anything in `rc.local.d` or `qubes-bind-dirs.d`, or a link or
  other non-file in their place. It does not look at `/rw/home` or `/rw/usrlocal`; *Coming from
  2.0?* says how to clear them once. Only root in `qmcp-mgmt` can
  write there, so a hit is treated as a sign of compromise, with the dom0 command to remove it.

### Fixed

- A compromise of `qmcp-mgmt` could outlive a restart as code. `qmcp-mgmt` is an AppVM, so its
  root came fresh from the template, but every start still ran `/rw/config/rc.local` and
  `rc.local.d`, read bind-dirs files from `/rw/config`, and kept `/home` (shell and session
  startup files, user units) and `/usr/local`, where Python finds modules before the system's
  `qubesadmin` even under `-I`. Install step 4 now turns `custom-persist` on (`qvm-service
  qmcp-mgmt custom-persist on`): a start runs none of these and keeps only the template's three
  bind directories. Measured on Qubes 4.3 with a plant in each place: with the service off all of
  them ran or took effect, with it on none did. `qmcp-mgmt` cannot turn the service off; the
  policy tests pin that it cannot set its own features or tag itself into scope. Records
  `qmcp-mgmt` must keep (projects, caps, proposals, the audit log) still persist and are its to
  write: residual risk 15 in `CLAUDE.md`.
- The policy file let the hub call `qubes.GetImageRGBA` and `qubes.WaitForSession` in dom0 with no
  dialog, and `qmcp-mgmt` `qubes.WaitForSession`. Stock Qubes allows neither; dom0 has no
  `qubes.GetImageRGBA` handler, and no qube called either there: not in a week of a test box's
  policy log covering every 2.0 install run, nor when `qmcp-mgmt` and the hub restarted under
  this release. All three lines are gone, so these calls are refused.
- The policy file's comment on the hub's block said an agent could not reach those services
  through any qmcp tool (an agent with a shell in the hub calls qrexec directly), and that the
  hub's USB listing covered itself and `sys-usb` (it covers dom0's own list). Both comments now say
  what the lines do; `CLAUDE.md` likewise.
- A create that raised while a qube of the same name appeared answered "a qube named ... exists
  and was left alone" even when the caller may not see that qube. It now answers as qubesd's
  refusal of a taken name does, as the name check under the lock already did.
- The hub's transport passed an Admin API reply without its status header through as a success.
  qubesd frames every reply, and every allowed `admin.*` call goes to it, so this was not
  reachable; such a reply is now refused.
- `CLAUDE.md` said `created-by-qmcp-mgmt` could never be removed. dom0 can remove it; no other
  qube can, so `qmcp-mgmt` itself could never let go of a revoked qube, which is the reason the
  anti-goal gives.
- A docstring said every birth network but "none" is an enrolled gateway; a project proxy of the
  new qube's slot is one too.

## [2.0.1] — 2026-12-25

A patch. Only the README and the version change; the code, the policy file and the MCP server do
not.

### Fixed

- The README's install cloned the hub's code with `git`, which Qubes' default Fedora template does
  not have, so the first command failed on a stock install. Step 2 now copies the release into the
  hub from dom0, the same tarball `qmcp-mgmt`'s template gets; `git clone` is the option for a
  template that has it. *Updating* puts the tarball first too.
- Uninstalling 1.2 left the features `supported-rpc.qmcp.RunInAIManaged` and
  `supported-rpc.qmcp.CopyToAIManaged` on the templates 1.x prepared, which Qubes recorded from
  the services 1.x wrote into them. The README now names both and how to take them out. Nothing
  reads them.

### Updating

Nothing to install: 2.0.0 and 2.0.1 run the same code. Read the README's new install steps if you
install again.

## [2.0.0] — 2026-12-25

A major. **No qmcp code runs in dom0.** dom0 keeps one policy file, `30-qmcp.policy`; every
service, timer and record, the `qmcp` command and the operator's window move into `qmcp-mgmt`, an
AppVM with no network. Code that reads AI-written bytes now runs there, not in dom0. You act beyond
"Updating" (the README's "Coming from 1.2?"); commands, options and records are removed or changed,
and hidden and anonymous projects are gone. 2.0 has no dom0 installer: 1.0's promise that each
release installs over the one before with `deploy/install.sh` ends here, and later releases install
as the README's "Updating" says. After the cuts below the hub has 22 tools, `qmcp-mgmt` serves 11
services (a lead calls 9), a proposal is one of 7 kinds, and `qmcp check` asks qrexec 36
questions.

### Added

- **`qmcp-mgmt` and its template `qmcp-mgmt-tpl`**: a clone of `debian-13-minimal` with
  `python3-qubesadmin`, GTK for the window and Qubes' notification agent for its notices, set up by
  `deploy/mgmt/install-in-template.sh` inside the template. The installer refuses a template where
  the user becomes root with no password. State lives on `qmcp-mgmt`'s private volume through
  Qubes' bind-dirs, so a `qvm-backup` of it carries all of qmcp's state.
- **`qmcp setup --pool-cap SIZE --private-cap SIZE`** (the window: Settings, *Set up...*): once,
  the empty project record, both caps and last the hub file. Until it runs the services refuse the
  hub; a second run is refused.
- **Instances.** qmcp installs side by side, each with its own policy file (`30-qmcp-N.policy`,
  rendered by `policy/instance.py N` outside dom0), `qmcp-mgmt-N`, `qmcp-mgmt-tpl-N`, hub
  `mcp-control-N`, and every tag, feature and AI qube name under `N-` (`N`: lowercase letters and
  digits, a letter first, at most 8, no reserved word). The default instance keeps 1.x's names. A
  lead of instance N is started with `QUBES_MCP_MGMT=qmcp-mgmt-N`.
- **`qmcp-use`**: the tag that enrolls a router. `qmcp-mgmt` reads a qube wearing it and writes
  nothing on it; on a TemplateVM it does nothing.
- **`qmcp-adopt`**: the tag that hands a qube to `qmcp-mgmt`, before `qmcp manage` or `qmcp guard`;
  the window's *Add a qube to AI space...* lists those qubes.
- **`qmcp project create LABEL --lead-existing LEAD`** (the window: *New project...*, "a lead that
  already wears its slot's badges"): re-enters a project whose lead wears its slot's badges with no
  record, as after the migration. It keeps the lead, its members, its dump sink (with `--dump`) and
  its model qube, and writes a networked lead's firewall to its model endpoint (`--model`, required
  then). It refuses a slot that has a record and any other badged qube by name. Never proposable.
- **`qmcp project delete --sink-removed`** (the window: "Forget a removed dump sink"): your word
  that a dump sink `qmcp-mgmt` can no longer see was removed, which frees the slot.
- **README *Backing up and restoring***: an optional example of nightly backups with stock
  `qvm-backup` (a dom0 unit and timer you write yourself, which stops `qmcp-mgmt` for the run), and
  the restore steps. qmcp itself has no backup feature.
- **New `qmcp check` items**: `passes` (the pass timer and service, the event daemon), `instances`,
  `1.x badges`, `leftovers` and `project audit`.

### Changed

- **`qubes_get_pool_stats` is `qubes_overview`**, and its description opens with "Call this
  first": it is where an agent learns whether it is the hub or a lead, its name prefix, its disk
  headroom and what it may use. The hub's reply adds `birth_egress`, the gateway a spawn from a
  TemplateVM gets by default (null when none is set or it no longer qualifies). A client or script
  that calls the old name gets "unknown tool".
- **The tools tell an agent what to do.** Each description now says what the tool is for and when
  to use it rather than its neighbour, gives the exact call for each use (`qubes_run`: a command,
  a file copy as `qvm-copy-to-vm -- DEST PATH` in the source qube with the policy's dialog rule,
  a job in a disposable it shuts down itself), what every reply field and refusal means, and what
  to do next. The server sends MCP `instructions` at initialize (what qmcp is, call
  `qubes_overview` first, the reach rules, dialogs, shutting down what an agent started), and
  `qubes-mcp help` prints them. Every tool carries MCP tool annotations (`readOnlyHint`,
  `destructiveHint`, `idempotentHint`, `openWorldHint`), listed to clients of protocol 2025-03-26
  and later; a stop, a removal and a proposal that removes or kills something on accept are
  marked destructive and not idempotent. All of it is a hint to the agent and its client, never a
  control.
- **The `qmcp` command and the window run in `qmcp-mgmt`** as its user, with no `sudo`; both refuse
  root. The window's forms show `/usr/bin/qmcp ...`.
- **The hub and the leads call `qmcp-mgmt` by name**, not dom0. A 1.x server's calls are refused.
- **The policy file is `30-qmcp.policy`** (1.x's was `30-mcp-control.policy`, which must be gone: it
  sorts first), linted with `qubes-policy-lint` and installed by hand.
  `qmcp check` reads it back with `policy.Get`, compares it byte for byte with the release's, and
  asks `policy.EvalSimple` its 36 questions; the 1.x precedence check over the policy directory is
  gone. Every qube the file names (`qmcp-mgmt`, its template, the hub, `sys-usb`) must exist before
  it goes in.
- **A new qube enters scope through qubesd**: `tag-created-vm-with` = `qmcp-birth mcp-ai` on
  `qmcp-mgmt` tags every qube it creates inside the create call.
- **AI may remove any qube it operates**, a widening of what the hub and the leads may do: the
  hub, and a lead in its own slot, remove a qube whoever created it, qubes you brought in with
  `qmcp manage` and qubes migrated from 1.2 included. Root in a qube already let AI wipe it. A lead
  stays yours to remove, and so does a qube waiting for review; a guarded, held or blocked qube is
  refused as before, and qubesd still refuses a running qube or one another qube uses. Guard or
  back up a qube that must survive. A removal also destroys the volume revision a wipe would leave
  until the next restart, and a removed qube's PCI assignment goes with it. Provenance is gone:
  no `qmcp-owner` feature is written, read or taken off (1.x's `qmcp-owner_<caller>` badge and a
  leftover `qmcp-owner` feature grant nothing), `qmcp list` and the window lose the "Created by"
  column, `qmcp gate` its owner lines (and `--json` its `unowned` and `owner_failed`), and the hub's
  `qube-revoke` proposal no longer takes `remove` (the hub removes such a qube itself).
- **An enrolled router is one wearing `qmcp-use`** that provides network, and it stays outside AI
  space. `qmcp gateway list` lists them.
- **A copy** (`qubes_clone`, a standalone from a template, a cloned lead) sets only the properties
  the policy lets `qmcp-mgmt` set, and its notes. `kernel`, `kernelopts`, `virt_mode`, `guivm`,
  `audiovm`, `management_dispvm`, the boot mode, `mac`, `ip` and `ip6` stay at Qubes' defaults;
  denied devices are copied through Qubes' add-only call; none of your own tags are copied.
  The policy lets `qmcp-mgmt` write a volume copy only into a qube still wearing `qmcp-birth`,
  which comes off as a create's last step, so a qube created and finished before any compromise
  of `qmcp-mgmt` is never overwritten in place. *Checking qmcp-mgmt from dom0* lists a qube that
  kept it. A copy reads only from AI space, never a guarded qube's private volume. `qmcp check`
  asks qrexec both rules, so an earlier policy file that overrides either fails it.
- **A disposable is Qubes' own**, named by Qubes: `qubes_spawn` no longer makes a named DispVM.
- **A command runs through Qubes' own `qubes.VMShell` as root**, not a qmcp service in the qube.
  `qubes_run` sends one shell line that runs the argv under `timeout`,
  then the command's stdin; the reply is the same `{ok, rc, stdout, stderr}`. Any qube with a
  qrexec agent answers from its first start. What differs: a command that cannot be started is its
  own exit status (127 when it is not found) with the reason on stderr, not an error reply; the
  output comes back once the command ends, buffered in the qube's `/tmp`; the 16 MiB reply cap now
  covers stdout and stderr together; and an empty command, a NUL, or a `cmd` whose shape does not
  match `shell` is refused as an invalid argument before anything is sent, and a `cmd` the qube's
  exec could not take (a word of 128 KiB or more, over 1 MiB in all) with "command too large".
  A command that ended with 137 in a qube whose `/proc/uptime` did not read is reported as such,
  neither a timeout nor its own exit. The policy allows
  `qubes.VMShell ... allow user=root` where it allowed the two in-qube services, with the same sources and
  targets, and repeats each of their denies for `qubes.VMShell`, so no other policy file grants it
  first; `tests/test_policy_v2.py` proves the decision for every source and target equals the old
  services'.
- **A p00 project proxy may sit on any enrolled router that qualifies**, a widening of what the hub
  may do: enrolling a router is your word that AI may use it, and the router's own rules stay the
  ceiling.
- **`qmcp-mgmt`'s pass runs every 15 s** (the lock sweep, the restore check), and
  `qmcp-events` runs it as soon as qubesd announces a qube or a tag change. The audit rotation has
  its own timer.
- **The audit log** is `/var/log/qmcp/qmcp-audit.log` in `qmcp-mgmt`; the install's mode is
  `/etc/qmcp/audit-mode` there. The 64 MiB dom0 free-space floor and 1.x's `audit-clock-moved`
  marker are gone. In install mode `ram` every principal writes to the one RAM log, so a flood within the budgets can push
  its oldest lines past the bound; accepted.
- **A dump sink** keeps `qmcp-birth` and `mcp-ai`, so `qmcp-mgmt` sees it. It may only take off the
  sink's dump badge and `qmcp-birth` (a project delete, after which the sink leaves its sight), never
  remove, start or run in it.
- **The window's forms no longer repeat the command's checks**: OK runs the command, which refuses
  in its own words and changes nothing; a form still refuses only what it cannot build (a missing or
  malformed field) or a read that changed since it opened.

### Removed

- **Hidden and anonymous projects, anonymous mode and the anonymity gate** (`project create
  --anonymous`, `--hub-sees`, `--note`, `install.sh --anonymous`, `qmcp project unblock`, `qmcp
  gate`'s anonymity verdicts, the window's Anonymity tab, `qmcp-hubblind`, `qmcp-anon`,
  `qmcp-stopped`). Separation is an instance; an anonymous instance is one whose only routers
  anonymise.
- **The gateway registry**: `qmcp gateway enroll`, `set` and `remove`, the updates tick and
  `install.sh --updates-via`. AI templates' updates go where Qubes' own updates rule sends them.
- **`qmcp export`, `qmcp import`, `qmcp migrate`** and the window's Export and Import.
- **dom0's code and units**: `deploy/install.sh`, `deploy/uninstall.sh`, the boot seal and its
  drop-in, the tmpfiles file, the root and `qubes` group split, `qmcp-gui` in dom0's menu.
- **Windows on a guarded qube**: `qmcp open`, `qmcp seal`, the `qube-open` proposal (the hub's
  `qubes_propose_open`) and the `qmcp-open` and `qmcp-open-fw` badges. To let the hub work in a guarded qube, `qmcp manage` it,
  then `qmcp guard` it again. `qmcp-mgmt` never runs a principal's command in another qube: no
  service relays one. A 1.x badge grants nothing; `qmcp check` warns on it, and `qmcp manage` and
  `qmcp revoke` take it off.
- **The proven-restore decision.** Gone: the `qmcp-owner-kept` feature, the records of replaced
  labels and of AI's removes (`/var/lib/qmcp/removed`) with their hourly pruning, and the lifecycle
  service's refusals to remove the source of a copy waiting for review or a qube whose removal
  could not be recorded. A qube back from a backup or a copy waits for your review; once you accept
  it, AI may remove it as any qube it operates. A `qmcp-owner-kept` feature a 1.x qube still
  carries is read by nothing.
- **The `qubes_events` tool and the service behind it.** It guarded nothing and added a read whose
  filtering had to stay right; it also let the hub hold its call slots for two minutes at a time.
  An agent polls `qubes_list` instead. qmcp-mgmt's own event daemon stays.
- **A project's own audit mode** (`qmcp project audit`, its window form, the record's `audit` key,
  the check item "project audit modes"). There is one audit chain per install, in the install's
  mode (`/etc/qmcp/audit-mode`: disk, ram or none), with its budgets, caps and retention.
  Placing each line by the projects its qubes belong to cost a badge read per
  state-changing call, and padded writes so that timing did not tell which project a name belongs
  to. A project that must log off disk runs in its own instance whose mode is `ram` from before its
  `qmcp setup`. A 1.2
  record's `audit` key is read and dropped. A refused call's line now names the qubes it was given.
- **1.x's in-qube services** (`qmcp.RunInAIManaged`, `qmcp.CopyToAIManaged`, `template-rpc/`),
  `qmcp template prepare` and `qmcp template refresh`, their timer and service units, the event
  daemon's refresh when a qube starts, the `qmcp-services` version label, the check item "in-qube
  services", and the window's Prepare forms. A command runs through Qubes' own `qubes.VMShell`
  (*Changed*), which needs nothing in the qube, so there is nothing to write, label, refresh or
  wait for. The services 1.x wrote into a template's root are never called again; `qmcp-services`
  on a qube is read by nothing (`qvm-features --unset QUBE qmcp-services`).
- **`qubes_copy`**: a copy is a command, `qvm-copy-to-vm -- TARGET PATH` run with `qubes_run` in the
  source qube, and Qubes' `qubes.Filecopy` policy decides it exactly as before (no dialog inside a
  slot, your dialog elsewhere, refused into a held or blocked qube, `qmcp-mgmt`, dom0 or `@dispvm`).
- **Building on a template outside AI space.** 1.2 built a lead on a TemplateVM of yours outside
  AI space and let a project approve one; 2.0 takes templates in AI space only, and `qmcp-mgmt`
  reads no TemplateVM outside its scope and copies no volume from one, `qmcp-use` or not
  (`qmcp-use` enrolls routers only; on a template it does nothing). Clone yours and hand the clone over
  (README, "Coming from 1.2?", step 3). A lead or worker already on a template of yours keeps running and taking commands; a
  spawn or clone from that template is refused, and a record that still approves it loads and is
  warned about by `qmcp check` ("approved templates"). Nothing about such a template widens.
- **Template install**: `qmcp template install`, the `template-install` proposal and the hub's
  `qubes_propose_packages`, the window's *Install packages...* form, and `qmcp-mgmt`'s
  `qubes.VMShell` into AI space, its last reason to run anything in a qube. Accepting a proposal
  reviewed package names, not the install scripts they bring, which run as root in a template every
  qube built on it then runs. `qmcp-mgmt` now holds no `qubes.VMShell` rule into any qube, and
  `qmcp check` asks qrexec to prove it is refused. A guarded template's packages are yours to
  install (README, "The window and the command").
- **`qubes_run_disposable`** and the server's teardown when it leaves: the kill-and-confirm loop
  after the command, the list of disposables in flight, and the kill on SIGTERM, SIGINT or the end
  of input. It repeated three calls an agent already has, and kept a second copy of the kill logic
  in the hub. An agent runs one command in a disposable with `qubes_spawn_disposable`,
  `qubes_run` (which starts it) and `qubes_shutdown` with `force`; `qubes_run`'s description says
  so. A disposable the agent leaves running is not killed when its session ends: it runs until it
  is shut down.
- **The `project-dump` proposal** and the hub's `qubes_propose_dump`. A sink for an existing
  project was one proposal kind and one tool for a single command the operator types in a second:
  the hub asks in the chat, and you run `qmcp project dump PROJECT` (or the window's *Dump sink...*).
  A new project still comes with its sink when the hub's `project-create` asks for one (`dump`).
- **The audit log's hash chain**: the `seq`, `prev` and `hash` of every line, the rotation's link
  to the old log's last line, `qmcp audit verify`, the window's *Verify the chain*, and the check
  items "audit chain" and "audit chain in RAM". `qmcp-mgmt`'s one user writes the log and could
  rewrite any chain over it, so a chain showed only what a backup of `qmcp-mgmt` shows. The log,
  its rotation, retention, budgets, caps and install mode stay; a rotated log's first line still
  names the file it continues. Lines from earlier releases keep their chain fields, read as any
  other line, and nothing checks them. To keep evidence against a later rewrite, back up
  `qmcp-mgmt` (`qvm-backup`) or copy the rotated logs out of it.
- **The audit retention's clock guard**: the hourly run's clock anchor (`/var/lib/qmcp/audit-clock`),
  its refusal to remove rotated logs while the wall clock ran more than a day ahead of the time
  since boot, and the "audit retention" failure that said so. It held only within one boot, and
  the clock comes from Qubes' clock qube, which AI space cannot set. Rotated logs are removed by
  the time in their names against the wall clock. 1.2 kept that anchor in dom0: if its uninstaller left
  `/var/lib/qmcp/audit-clock` there, `sudo rm` it in dom0. To keep rotated logs past a clock you do not trust, set `qmcp settings set
  --audit-keep-days off`.
- **The check of a lead's live firewall against the rules you accepted** (the "lead firewalls"
  pass and failure). Only you and `qmcp-mgmt` can write a lead's firewall, so the check watched for
  your own changes in dom0. `qmcp project firewall NAME` still shows the accepted rules beside the
  live ones, and the window's lead firewall pane shows both. The accepted rules stay on the
  project's record: `project firewall` writes them, `--accept-current` takes the live ones, and
  `qmcp check` still warns on a networked lead with none ("lead firewalls not accepted"). The
  "lead DNS" warning about a DNS rule 0.9.21 wrote for an address endpoint is gone with it: no 2.0
  path writes that rule, so it only ever named rules you chose.
- **The `qubes_state` tool.** It read four properties `qubes_props_get` reads; an agent asks
  `qubes_props_get` for `power_state`, `netvm`, `template` and `provides_network`.
- **`qmcp check`'s items "name namespace" and "project name spaces"**: `qmcp-mgmt` cannot see a
  qube outside its scope, so they could only ever judge what it sees, and the collision they looked
  for, a create in a caller's own space meeting a qube it cannot see, is the accepted residual. A
  qube you want unseen there takes a name outside the space.
- **JSON-RPC batches.** MCP 2025-06-18 dropped batching; the server runs nothing in a JSON array
  and answers each request in it with its own "invalid request" error, under its id. A client
  sends one message per line.

### Fixed

- **Whonix's gateway side never runs in AI space**: a qube wearing a scope tag or `mcp-ai` sends no
  `whonix.GatewayCommand` or `whonix.SdwdateStatus` and receives no `whonix.NewStatus` or `sdwdate`
  connection. Whonix's addon tags `anon-gateway` any qube on a template that advertises
  `whonix-gw`, which a managed template may do for itself; that route is open in 1.2.x.
- **An accept raced by a reject no longer ends `failed`**: an accept wrote its decision under its
  final name before its contents, and a reject that listed the store in between closed the
  proposal as failed after the accept had run its command and said `accepted`. A decision now
  appears whole or not at all. Open since 0.9.20; no authority moved, the record was wrong.
- **A create no longer tells a caller which kind of qube holds a name in its own space**: a name
  held by a qube the caller cannot see answers as qubesd's own refusal does (`create failed`,
  `clone failed`), and only after every other check, so a refused network or template answers the
  same whatever the name. What is left is named under the residual risks.

### Security

- **The decider moves out of dom0.** `qmcp-mgmt` decides every `qmcp.*` call; the policy bounds
  which qubes it may change (those wearing `ai-managed`, `qmcp-birth` or `qmcp-adopt`), which
  properties and tags, and that it never sets or removes Whonix's `whonix-gw`. It cannot bound what
  it changes them to: `qmcp-mgmt`'s code alone keeps an AI qube's network and template inside your
  choices, so a compromised `qmcp-mgmt` can put an AI qube on any network-providing qube or
  template. Detected (the README's "Checking qmcp-mgmt from dom0"), not prevented. The hub and the
  leads still meet the decider directly: `qmcp-mgmt` sees the real qrexec caller.
- **Outside a project slot, the dialog services answer as stock Qubes does**, a widening of what AI
  space may do. A copy, a clipboard paste, opening a file or URL, starting an app and reading an
  image (`qubes.GetImageRGBA`) from an AI qube into the hub, a lead or a guarded qube, or from a
  dump sink back into AI space, take your dialog; an AI qube can raise one at any time. Still
  refused: anything into or out of a held or blocked qube, every call into `qmcp-mgmt` or its
  template but the hub's and the leads' services, Qubes' bare `@dispvm` shortcut from AI space, and
  an anonymous workstation opening anything outside anonymous qubes (Whonix's rule). Inside a slot,
  copies stay dialog-free.
- **`qmcp-mgmt`'s by-name badge reads that the policy refuses raise no dom0 notice**, so a principal
  naming qubes outside the scope cannot raise notices at will.

### Updating from 1.2

Not by "Updating": follow the README's "Coming from 1.2?" (notes, 1.2.x's own uninstaller and a check
that `30-mcp-control.policy` is gone, the stock `qvm-tags` steps, the install, `qmcp project create
--lead-existing` per project, and the hub's and every lead's `~/qubes-mcp` updated).

## [1.2.3] — 2026-12-19

A patch. Only the installer changes; dom0's services, the MCP server, the in-qube services and
the rulebook do not.

### Fixed

- `deploy/install.sh` refused a dom0 user whose name has a capital letter (`'X' is not a user
  name`), and `--gate-user` went through the same check, so qmcp could not be installed for such
  a user at all. Fedora's tools and the Qubes installer create such names. The check now takes
  systemd's strict rule for `User=`: a letter or `_`, then letters, digits, `_` and `-`, at most
  31 characters. It runs in the C locale, so a letter outside ASCII is still refused, and the
  name stays safe in the line that writes it into the gate's and the refresh's units. Tests run
  the check as written on accepted and refused names, in two locales.
- `CLAUDE.md` and the README fetch this release's tarball.

### Updating

Install over 1.2.2 as the README's "Updating" says. Nothing else to update: no template reads as
behind. To roll back, install 1.2.2 over it, where your user's name allows that.

## [1.2.2] — 2026-12-19

A patch, documentation only: no code, rulebook or in-qube service changes.

### Fixed

- 1.2.1 stopped the hub reading a hidden project's disk use from its own disk figure, but the
  hub can still measure it through a lead. It runs commands as root in every lead it sees, and
  a lead's creates are judged on the real sum over AI space, so where a lead's create starts to
  be refused with `pool cap exceeded` moves with what the hidden project holds. `CLAUDE.md`
  lists this among the residual risks, with when the probe works and what it leaves in the
  audit log; a hidden project's lead can signal to a visible lead the same way.
- `CLAUDE.md` and the README fetch this release's tarball.

### Updating

Nothing to do. Installing over 1.2.1 is optional: it changes only the version qmcp reports and,
as every install does, takes every open window off. No template reads as behind. To roll back,
install 1.2.1 over it.

## [1.2.1] — 2026-12-19

A patch. dom0's services change how they count a hidden project for the hub, and an MCP
tool's description changes; the in-qube services and the rulebook do not.

### Fixed

- The hub could read a hidden anonymous project's disk use: `qubes_get_pool_stats` gave it the
  sum over all of AI space, and the projects it sees, with their use, are listed beside it; the
  difference was the hidden projects'. A hidden lead could also signal to the hub by creating
  and removing workers. The hub's figure now counts a hidden project's members at the project's
  quota, whatever they hold, and the hub's creates are judged on that figure as well as on the
  real sum. So the hub's room shrinks by every hidden project's whole quota, used or not.
  While the project records cannot be read the hub's three figures are null, as its project list already was. Tests pin
  the figure, the hub's gate, a lead's gate and the unreadable case.

- `qubes_get_pool_stats` now tells a lead that its creates must also fit the pool cap over all
  of AI space, which it is never shown: `project quota exceeded` is its quota, and `pool cap
  exceeded` is the pool cap even when its own headroom is left. More quota does not help then.
  A lead that read its quota's headroom beside `pool cap exceeded` asked for more quota three
  times. A test pins the wording.
- `LICENSE` and `pyproject.toml` carry the author's name only: the email address they gave is
  retired.
- `CLAUDE.md`'s install lines fetched the 1.1.0 tarball; they fetch this release's, and its
  roadmap names 1.2.0 and 1.2.1.

### Updating

Install over 1.2.0 as the README's "Updating" says, then update the hub's and each lead's copy
of `qubes_mcp/` and restart their agents' MCP clients. No template reads as behind. To roll
back, install 1.2.0 over it.

## [1.2.0] — 2026-10-25

A minor, and **a widening of what AI space and the hub may do**: each may make project proxies
and put its qubes behind them.

### Added

- **Project proxies.** A qube in p00 or a project may provide network to that slot's members:
  a VPN or SOCKS client, an intercepting proxy, or an internal network with no way out. The hub
  or a lead makes one by spawning an AppVM or a StandaloneVM with `provides_network`
  (`qubes_spawn`); the operator makes an existing managed qube one with `qmcp project move QUBE
  TARGET --proxy`, or the window's Move form. dom0 puts the new badge `qmcp-proxy` on it with
  its slot's badges, then sets `provides_network`. A proxy is managed like any member, sits on
  an enrolled gateway its slot may use, on another proxy of its slot, or on no network, and
  serves its own slot's members only. It is never a lead, a model qube, an enrolled gateway, a
  disposable or a template, and it is never cloned. `provides_network` is still not a property
  a principal may set later: qubesd accepts that change even on a running qube.
- **A create may be born on a proxy.** `qubes_spawn`'s `netvm` (and a clone's inherited one) may
  be a proxy of the slot the new qube joins, whose chain ends on a network that slot may use: a
  project's worker list, or for p00 the hub's own birth network, so a proxy never gives the hub
  a gateway it could not put a qube on directly. Any other name gets the same refusal as before,
  for one that exists or not. The chain is judged again under the create lock.
- **`qmcp check` judges every proxy** (item "project proxies"): one slot, its network, every qube
  on it a member of that slot and no lead. A qube on a proxy no longer fails "AI networks";
  a qube that provides network without the badge is still a gateway outside the guarded state.
  The anonymity gate judges a member on its project's proxy through that proxy, itself a member.
- **The window** shows a proxy's role, what it means on the proxy and on each qube behind it,
  and offers the tick in the Move form; the `list` rows carry a `proxy` field.

### Changed

- **A qube that provides network is a gateway unless it wears `qmcp-proxy`.** Everything that
  held for a gateway still does (guarded, never spawned from, the enroll check); a proxy is a
  member instead. A model qube and a lead's source still refuse any qube that provides network.
- **`qmcp project delete`** removes a project's qubes before the proxies they sit on, as qubesd
  needs.
- **`qmcp revoke`** (and an accepted `qube-revoke`) clears the network of a qube on a proxy before
  it leaves AI space, and refuses a proxy that still serves anyone.
- **A proxy held for review or stopped by the gate** serves no new qube, and the lifecycle service
  refuses to start a qube behind one (qubesd would start it first). An exec or a copy into a
  halted qube behind a held proxy still starts it; that is a residual risk in `CLAUDE.md`.

Measured on Qubes 4.3.2 on the development box before the design was settled: an AppVM on an
AI-managed Debian 13 template and a standalone both route clients; root in a proxy lifts its
clients' Qubes firewall rules with two `nft` commands; the rules of the chain's topmost proxy,
carried out by the router above, still bound its clients at one hop and two; a proxy that stops
translating addresses cuts its clients off (all over IPv4; IPv6 through a proxy not measured); qubesd refuses loops, a network that does not provide network,
and un-proxying a qube in use. These are in `CLAUDE.md` under "Project proxies" and the residual
risks.

### Upgrading

Install over 1.1.0 and follow the README's "Updating" steps. The in-qube services and the
rulebook do not change, and no qube becomes a proxy by the update. To roll back, first clear the
network of every qube behind a proxy, then remove each proxy or make it a plain member
(`qvm-prefs P provides_network False`, `qvm-tags P del qmcp-proxy`): 1.1.0 reads any qube that
provides network as a gateway, seals it from AI and fails `qmcp check` on it and its clients.
Then install 1.1.0 over it.

## [1.1.0] — 2026-10-24

A minor, and **a widening of what AI space and the hub may do**: each may put a desktop
notification in front of the operator.

### Added

- **Desktop notifications from AI space and the hub.** The rulebook allows `qubes.Notifications`
  from any qube in AI space and from the hub through `@default`, which Qubes sends to dom0, as
  Qubes' own default policy does for any qube; addressed to another qube it is refused. 1.0.3
  refused them all, and Qubes showed a "Denied: qubes.Notifications" notice at every start of an
  AI qube, whose notification agent asks when its session starts (measured on the development
  box with a Debian 13 template; the `qubes.WindowIconUpdater` notices such a start also
  raised are silenced the same way, below). Qubes' notification proxy in dom0 names the sender
  on every one (application `Qube: <name>`, the qube's label as icon, `<name>: ` before the
  title), shows the body as plain text and replaces control and bidi characters; qmcp's own
  notifications have the title `qubes-mcp` with no qube's name before it. The proxy sets no rate
  limit: a compromised qube can flood the desktop, and `qvm-kill` on the qube it names stops
  it. Both are residual risks in `CLAUDE.md`.
- **A stopped or held qube's notifications are refused without a notice.** The rulebook refuses
  `qubes.Notifications` from a qube the anonymity gate stopped (`qmcp-blocked`) or one held for
  review (`qmcp-quarantine`) with `notify=no`, ahead of the lines that refuse it everything
  else, so starting one by hand raises no "Denied" notice for it. `qmcp check` and the installer now
  check 62 claims of the rulebook against files that sort earlier, the stopped or held
  notification among them.
- **No `Denied` popups at an AI qube's or the hub's start.** `qubes.WindowIconUpdater` stays
  refused from AI space and the hub — nothing there sends a window icon for dom0's GUI to
  parse — but now with `notify=no`, so the five `Denied: qubes.WindowIconUpdater` notices
  Qubes raised at every start are gone. The rulebook's precedence check confirms qmcp's deny
  still outranks Qubes' own default, which allows the icon updater for any qube. A stopped or
  held qube's `qubes.GetDate` and `qubes.WindowIconUpdater` are refused with `notify=no` too,
  as its notifications already were, so starting one by hand to review it raises no notice at
  all. These six decisions are among the 62 the installer and `qmcp check` verify.

### Changed

- **The versioning rule (1.0.0's entry) is amended.** AI agents are the API's consumers, and the
  version follows semantic versioning for them and for the operator. **Patch:** a fix,
  including a security fix that takes something away from AI space. **Minor:** an addition,
  including a widening of what AI space or the hub may do, which the release notes name as
  such. **Major:** a change that breaks how AI space or the operator uses qmcp for any reason
  but a fix: a tool, command, option or record removed or changed in shape, a refusal that is
  not a fix, or an update that needs the operator to act beyond the README's "Updating" steps.
  The anti-goals never change, not even in a major.

### Upgrading

Install over 1.0.3 and follow the README's "Updating" steps. The in-qube services do not
change, so no template reads as behind. A qube that was running when you installed, the hub
included, sends no notification until it restarts (measured for the hub and for an AI qube on the
development box). To roll back, install 1.0.3 over it.

## [1.0.3] — 2026-10-24

A patch: root no longer follows what the services may put in the directories they share.

### Fixed

- **A subdirectory of `/run/qmcp` could be swapped for a link.** `/run/qmcp` was group-writable,
  so code running as the services' user could rename `calls/`, `qubes/`, `open/` or `audit/` and
  put a link to any directory in its place; every open root makes inside then resolved through
  the link, whatever flags it used. `/run/qmcp` is now 2750, writable by root alone (renaming or
  replacing an entry takes write permission on its parent), and what the services make there
  themselves, or take and may have to make again, moved into `/run/qmcp/state/`: the create lock
  and its turnstile, the proposal store's and the gate's locks and the gate's heartbeat, the
  count of audit lines that could not be written, the restore check's failure records and the
  in-qube writer locks. Only root's own `projects.lock` stays beside them. `qmcp check` fails on a
  `/run/qmcp` that is not root's or that the group or others may write, on a subdirectory that
  is not a directory, on a missing `state/`, and on a missing create lock, create turnstile or
  proposal-store lock (a missing gate lock or heartbeat already failed it).
- **Root followed links and waited on FIFOs in the shared directories.** The count of unwritten
  audit lines (written through a link: root would truncate and write any file), the gate's,
  the records' and the proposal store's locks (a link made root create an empty file anywhere),
  the RAM chains' pad, the chains where root reads them, the callers' counters, the proposal store's
  files and claims, and the gate's heartbeat (which the gate's timer writes, not root) were
  opened with flags that follow a link or block on a FIFO. Each now opens no link, never blocks, and refuses anything but a plain file
  (`core.open_run_file`); a refusal goes the way a failed open of that file already went. A
  rotation sets the old log read-only through the file it holds, not by its name, and `qmcp
  export` gives the file to its user through the file it wrote, not by its name in that user's
  home.
- **`qmcp check` read the whole audit log into memory to verify it.** It now walks the chain a
  line at a time, and a line longer than any record (1 MiB) breaks the chain there.

On a stock dom0 the services' user can already act as root through sudo, so none of this gave
code running as that user anything; it matters on a dom0 where it cannot.

### Upgrading

Install over 1.0.2; nothing beyond the README's "Updating" steps.

## [1.0.2] — 2026-10-23

A patch: the known debt of 1.0.1, cleared.

### Fixed

- **The installer's Python could be replaced from the directory it was run in.** `install.sh` runs
  python3 as root with `-c`, `-` and `-m`, and each of those puts the current directory first on
  Python's path, ahead of the release's: a `qmcp/` directory (or a `compileall.py`) where the
  operator ran `sudo bash .../install.sh` would have run as root in its place. The installer now
  exports `PYTHONSAFEPATH=1` before its first python3, and refuses, before it changes anything, a
  python3 that does not honour it (one older than 3.11). It also turns off root's user site and
  clears any `PYTHONPATH`, `PYTHONHOME` or other `PYTHON*` setting the caller's environment
  brought. The upgrade advice it prints, and the migration steps for v0.9.16, run `python3 -P`.
- **Root followed links in `/run/qmcp/open`.** A window record, and the pending kill a seal turns
  it into, were read and written with an open that follows a symbolic link and waits on a FIFO,
  in a directory the services' group may write: code running as the services' user could have had
  root's `qmcp open` or `qmcp seal` write a record through a link to another file, or hang on a
  FIFO. A window record is now read and written opening no link and no FIFO (a record that is
  one reads as unreadable, which seals the window), and replaced in one rename from a file
  created afresh; the restore check's new failure records do the same. Other files root opens
  under `/run/qmcp` still follow a link; on a stock dom0 the services' user can already run
  anything as root through sudo, so this matters only on a dom0 where it cannot.
- **`qmcp check` judged a model qube's way out by its network alone.** A model qube with no network
  that dom0's policy gives Qubes' update proxy (a `whonix-updatevm` tag, which Qubes' own policy
  sends to `sys-whonix`, or a rule naming it) still reaches the network, and its leads through it.
  The check now asks qrexec's parser where the qube's updates go, as the anonymity gate already did
  for an anonymous project, and fails when they go anywhere; a policy that does not load is an
  error.
- **`qmcp revoke --remove` refused too little before it acted.** It did not see a qube that another
  qube uses as its management disposable, GUI qube or audio qube, so Qubes refused that remove
  after the revoke. It now refuses one before anything changes, and a read of those that fails
  refuses too. A remove that lands takes the qube's lock file and turnstile with it, as every other
  remove qmcp makes does, instead of leaving them for the gate's sweep (one a call still holds
  is left for it).
- **A failure the restore check kept repeating wrote an audit line every 15 seconds.** A hold, or an
  owner-badge decision, that kept failing the same way logged once per pass, about 5,760 lines a
  day for one qube. It now logs once, and again only when it fails another way or succeeds (a
  record per qube, by its UUID, and step under `/run/qmcp`, which a boot clears). Every pass
  still reports it on standard error and exits 3 (1 when an anonymous project is unsound).
- **Two audit rotations in one second failed.** The second found the first's name taken and
  stopped at its link, and `qmcp audit rotate` by hand showed a traceback. A rotation now waits for
  the next second rather than taking a name retention would not match, and one that fails says
  `not rotated` and that the log is unchanged; one whose last step fails takes the name it gave
  the log off again.
- **`qmcp audit tail` read the whole log.** The window reads it on every refresh. It now reads from
  the end, only as far back as the lines it shows; `qmcp check` still walks the whole chain.
- **`qmcp template install` on Arch failed through a slow update proxy.** pacman gives up on a
  mirror that has not answered in 10 s; through an anonymising update proxy an answer took 17 s
  (measured on Qubes 4.3.2), and every mirror timed out. The install now runs pacman without that timeout; dom0
  still stops the whole install after 30 minutes.
- **`qmcp check` warned on every run that it could not look in another user's home.** On a dom0
  with a second member of `qubes`, a check run as the operator cannot read that home for v0.9.16's
  leftovers, and said so as a warning each time. It is now a note on the item's pass: a leftover
  unit there starts a program the installer removed, and the process scan, which still fails the
  check, finds a daemon that runs. `sudo qmcp check` looks in every home.

### Changed

- **The README says how to run a lead tool-only**: its agent with qubes-mcp's tools and none of its
  client's own, so a model a page has talked round cannot read the lead's model key or run
  commands in the lead; and that the hub itself was measured on Debian 13 only.
- **The design document names a residual risk it already accepted**: an enrolled gateway outside AI
  space is named to the hub. It also gives a lead's calls timed end to end, from a lead, naming
  another project's hidden lead against a missing name: not told apart (one 60-pair group was,
  in the direction a leak would not give).
- **The tests cover more.** The fake qubesadmin answers a stale handle to a removed qube as
  qubesadmin does (measured on Qubes 4.3.2: `features.get` gives its default, the other feature
  reads and writes, tag reads and adds and the property list raise, a tag discard answers
  nothing). The window's Move form takes its tick and its network line from the window's model,
  and a test holds them to `qmcp project move` itself. A spawn's template tags are tested as read
  under the create lock. An allowance in the strict-read test covers exactly the swallowing reads
  it was written for, no more.

### Upgrading

Install over 1.0.1; nothing beyond the README's "Updating" steps.

## [1.0.1] — 2026-10-23

A patch: v0.9.16's consent daemon no longer survives an install.

### Fixed

- **v0.9.16's consent daemon survived every install.** That release ran it as a systemd `--user`
  unit of the operator's (`~/.config/systemd/user/qmcp-consent.service`, wanted by
  `graphical-session.target`), listening on `/run/qmcp/consent.sock`. The installer removed the
  daemon's file but neither stopped it nor removed the unit: until the next reboot it went on
  running from the deleted file inside `/run/qmcp`, and the unit stayed enabled, to fail at each
  login. Nothing in 0.9.17 or later talks to it. The installer now stops the unit through the
  user's own manager, for every member of `qubes` and uid 1000 that has a session, ends any copy
  still running, removes the unit and its wants link as the home's owner, and removes the socket.
  `qmcp check`'s "v0.9.16 leftovers" fails on any of them and names a running daemon's pids; a
  process list that does not read is an error, and a home it cannot read as the user running it is
  a warning, not "none".
- **`qmcp check` did not see rotated audit logs that no retention removes.** Retention removes
  only the names `qmcp audit rotate` makes (`qmcp-audit.log.<UTC time>`). A file beside the log
  named like a rotated one, such as `qmcp-audit.log.1` from a hand rotation, stayed forever,
  unreported. The check now warns on each ("audit retention"); remove it by hand once it is kept
  where you want it.

### Upgrading

Install over 1.0.0; nothing beyond the README's "Updating" steps.

## [1.0.0] — 2026-10-22

**1.0: 0.9.39's code, released as stable.** The code is 0.9.39's, line for line; this release
changes only the version and the docs. It was tagged after 0.9.39 passed on a test machine that
had been reinstalled from stock Qubes 4.3.2 and set up by the README's own steps (2026-10-19),
then updated to 0.9.39 by its "Updating" steps. There the seat suite passed 49 of 49 checks, the
red-team suite 41 of 43 probes and a lead's seat 61 of 62 checks, none failing; the other three
need a model qube, which that machine did not have.

### What 1.0 promises

- **The trust model and the anti-goals in `CLAUDE.md` are the contract**, among them: dom0 is the
  only enforcement point and qrexec's caller the only identity; the hub asks and only the operator
  decides; nothing relays between a principal and dom0, and nothing writes the policy at run time.
  The anti-goals never change, not even in a major. A change that widens what AI space or the hub may do, or drops a
  property of the trust model, takes a major version, and its entry says so first. (Amended in
  1.1.0: a widening is a minor, named as such; see that entry.)
- **Each release installs over the one before it** with `deploy/install.sh`, and its entry here
  (and the README's "Coming from" note) says what that update asks of you. From an older release,
  read each entry in between.
- **The version says what an update asks of you.** A patch fixes and a minor adds (a command, an
  option, a tool, a setting; one that widens what AI space or the hub may do is a major, as above); both
  install over the last release with nothing beyond the README's "Updating" steps. A major is a
  release that needs you to act beyond those steps, or that removes or changes a command, an
  option, an MCP tool or a record the last one had. A fix that takes something away from AI space
  is a patch even when it changes what an MCP tool allows, and its entry says what AI space can no
  longer do.
- **Fixes go to the newest release only.** There are no maintained older branches.

What 1.0 does not promise is in the README's Caveat and in the residual risks in `CLAUDE.md`: the
hub is part of the trust boundary, and the limits stated there stay.

### Upgrading

Install over 0.9.39 and follow the README's "Updating" steps. The code does not change, only the
version, so no template reads as behind. The installer still seals every open window before the
policy goes in, killing an open qube that runs, as every install does. To roll back, install 0.9.39 over it.

## [0.9.39] — 2026-10-22

**The fixes of a last audit before 1.0.** Five reviewers read 0.9.38 again, each a part of the
code, with most of their time on the code 0.9.29-0.9.38 added; the fixes were then reviewed again,
seven rounds, until one found nothing that let AI space past a guarantee, and that round's findings
are fixed here too. AI space could get past two guarantees: parallel disposables could pass the
pool cap, and the hub could make the operator's copy of a qube removable. Every defect found is
fixed, most with a test; two limits stay, now stated in the design's residual risks: a change whose
process is killed before its audit line, and an operator command's own cached domain list.

### Fixed

- **The pool cap and a lead's quota hold for parallel disposables.** qubesadmin reads the domain
  list once per process, and a disposable's budget was summed on the list read before its wait
  for the create lock, so several parallel `qmcp.SpawnDisposableAIManaged` calls each found the
  same room. The budget now sums a list read under the lock. The test fake gains qubesadmin's
  list-once cache (`fakequbes.ProcApp`).
- **The hub can no longer make the operator's copy of a qube removable.** An accept or a reject
  rewrote the label a copy made earlier still wore, and the hub could remove a copy's source
  before the restore check decided the copy: either way the copy then read as a restore whose
  original is gone and kept the hub's owner badge, which let the hub remove it. Accept and
  reject now record the label they replace in dom0 (`/var/lib/qmcp/replaced-labels`), the
  restore check never proves a restore on one of them, a qube whose `qmcp-owner-kept` names
  another qube that exists is a copy, the lifecycle service refuses to remove the source of a
  copy that waits for review and records in dom0 every qube the hub or a lead removes
  through it (`/var/lib/qmcp/removed`, kept at least a week and while a label names it; a copy naming one is
  never a restore, even one still being cloned when its source went), and qmcp's own clones no longer copy `qmcp-owner-kept`. A label
  that is not a UUID proves nothing and is not recorded. A source the operator removes by hand
  before the next pass is still the residual the design states.
- A lead change with `--keep-old --add-old-network --model` on a project with a model qube no
  longer saves the old lead's own network onto the worker networks before the old lead is
  demoted: a failure in between left it the lead with its network on the list.
- `qmcp revoke` kills the qube whatever fails after its badges come off (a read-back, the
  `default_dispvm` pin), and says both; a lead's demotion kills before it reports a badge that
  did not come off.
- `qmcp gate` judges the anonymous projects first and then runs the restore check, whose waits are
  bounded in all (the create lock 10 s in its turnstile; the qubes' locks 10 s together, then the
  hold without the lock, settled together within 5 s). A restore with calls held on many qubes
  could keep the gate from judging anything inside its 60 s. Creates kept in flight can still
  delay a hold past one pass, as the design's residual says; `qmcp gate` says so and exits 3 (1
  when a project is not sound).
- A window's end is judged by the clock since boot as well as the wall clock: a clock stepped back
  no longer lengthens a window, even past 24 h.
- Removing old audit logs pauses while dom0's clock may have moved (drift against the clock since
  boot, or a jump across a boot), until the operator removes `/var/lib/qmcp/audit-clock-moved`;
  `qmcp check` warns (`audit clock`). A clock stepped forward could remove every rotated log at once.
- A principal's daily audit budget and hourly cap are counted on the clock since dom0 booted,
  never the wall clock: a clock stepped back no longer gives a fresh share, nor does one stepped
  forward and corrected lock a principal out.
- A rotated audit log is read-only from its rotation on; `qmcp check` checks each rotated log on
  disk against the next one's anchor, and `qmcp audit verify` each rotated file of the chain it
  verifies, so lines cut from its end are found.
- A proposal stored more than 5 minutes ahead of the clock reads as expired.
- An install over qubes still wearing slot badges no record backs (after `uninstall.sh --purge`)
  refuses until it is run with the new `--strip-stale-badges`, which takes them off, routed ones
  first, before the policy goes in; `uninstall.sh --purge` says so.
- An upgrade from before 0.9.33 with no keep-days setting and rotated logs older than 90 days
  writes the setting `off`, and says so, before the hourly timer can remove them.
- With `/etc/qmcp/hub` unreadable in anonymous mode, the gate's stop reaches the hub by the name
  the installed rulebook gives it.
- `qmcp project unblock` exits 1, and its audit line says not ok, when a qube was not unblocked;
  it reads each qube's badges back.
- `qmcp manage` drops a seal's pending kill; `qmcp revoke` marks a window (open, or a kill still
  owed) as a pending kill before any badge comes off and drops it once its own kill read back,
  or, when it leaves the qube running on purpose, once its badges read back gone, so the timer no longer kills a qube the
  operator just handed to the hub or left running; the hub's `qube-revoke` with `shutdown`
  false is refused for a qube a seal still owes a kill.
- `qmcp check` fails when `qmcp-seal.service` is not enabled or its drop-in does not order Qubes'
  autostart after it (`boot seal`), and when `/var/lib/qmcp/removed`, which the installer's
  tmpfiles makes, is missing or not the services' to write (`removal record`).
- A lead's removal and a project delete kill and remove each qube under that qube's lock (or,
  past its wait, without it, and again under it if that remove failed), so a hub's start admitted in between no
  longer leaves it running unreported.
- The restore check re-reads, under the qube's lock, that a qube is still in scope, and takes a
  hold back off one a reject or a revoke took out of AI space meanwhile; `qmcp restored reject`
  takes off a hold the pass put on while it ran.
- `qmcp guard` of a qube already in AI space no longer reads the gateway registry or the mode
  file: an unreadable one stopped a guard that only takes authority away. A qube joining AI space
  whose registry does not read is refused with that reason.
- `--model-qube` on a qube waiting for review is refused before anything changes; it refused at
  the first badge, after the lead and the qube had lost their networks.
- Project records, a request or a window record nested too deep read as unreadable rather than
  raising.
- A dom0 service refuses a request that has not arrived whole within 15 s, so a stream left open
  holds the caller's call slot for 15 s at most (a lead that keeps re-opening them is the "busy
  leads" residual).
- The event stream passes feature events only for the keys the hub may set itself; dom0's own
  labels and records (`qmcp-id`, `qmcp-owner-kept`, `qmcp-services`) stay out.
- `qmcp template refresh` logs each qube as soon as it is written, takes the qubes in a random
  order, and starts no write after 240 s, so a run cut short by its unit loses no line and
  stalled qubes cannot starve the rest; a qube whose label write failed is said and logged.
- `qmcp template prepare` says when a template it started did not stop after a failed write.
- Accepting a `qube-open` while a gate run holds the gate's lock past its 10 s wait is refused and
  the proposal stays pending; it was consumed as failed.
- The hub's server runs the long tools (`qubes_run`, `qubes_copy`, `qubes_run_disposable`,
  `qubes_events`, the creates and `qubes_start`) on their own threads, so long calls no longer
  hold up a list or a kill in the server; dom0's cap of 8 hub calls at once still applies.
- A proposal tool whose reply never came says the proposal may be stored.
- The `qubes-mcp` command line escapes non-ASCII in its output, so a qube's C1 controls and bidi
  characters never reach the terminal raw.
- `qmcp audit tail --caller C` gives one caller's last lines, and the window's Audit tab has a
  Caller chooser: 200 calls of a busy hub no longer push the operator's and the gate's lines
  off the tab.
- The window: Import no longer refuses an interrupted import the command finishes; the project
  forms refuse a hidden project's disposable template for a project the hub sees before OK;
  Revoke refuses Remove before OK where the view shows the command's refusal; Accept all
  re-checks every row it showed; the Audit tab and Rotate follow the install's audit mode and
  say which chain they show; the failed-read status names Guard; the open and held texts say
  what they leave out; `restored accept`'s help names the owner badge.

### Upgrading

Install over 0.9.38. See the design's "From v0.9.38" note: an install after a purge may need
`--strip-stale-badges`, and each principal's audit budget starts afresh once (the counters 0.9.38
kept count by date; a rollback does the same). The clock check of the audit log's removal begins
once an hourly run has noted the clocks: the first run after the install removes by age as before.
To roll back, install 0.9.38 over it; the new records (`/var/lib/qmcp/replaced-labels`, `removed`,
`audit-clock` and `audit-clock-moved`) stay, and nothing older reads them.

## [0.9.38] — 2026-10-19

**A hidden project's disposable templates stay its own.** Found while reinstalling the test machine: qmcp let one
disposable template be approved by a hidden project and by a project the hub sees. The hidden
project's hide puts `qmcp-hubblind` on the template, a disposable is born with its template's
tags, and the birth stamp refuses a child that arrives hidden for a project the hub sees: every
disposable that project made from the template was rolled back ("birth stamp failed (rolled
back)"), while `qmcp check` and the anonymity gate stayed GREEN. Nothing leaked; the stamp's
refusal was the safe one.

### Fixed

- `qmcp project create` and `qmcp project edit` refuse to share a disposable template between a
  hidden project and one the hub sees, either way round, naming the other project; an accepted
  hub proposal to create a hidden project meets the same refusal. A disposable template that
  wears `qmcp-hubblind` with no hidden project naming it is refused for a project the hub sees
  too. Two hidden projects may still share one through these commands. `qmcp project edit
  --template` and the window's edit form replace the whole list and check every template on it,
  so they refuse while the list keeps a share made before this release; an edit of networks or
  quota only is not checked, and an accepted `project-edit` proposal checks only the templates
  it adds.
- `qmcp check` warns ("hidden templates") when a project the hub sees approves a disposable
  template that wears `qmcp-hubblind` or that a hidden project's record names: a share made
  before this release, or one whose hidden project has let the template go or been deleted,
  since the badge stays on the template. It names the template and the project; give that
  project a disposable template of its own.
- A hub proposal that names a disposable template a hidden project's record names fails as one
  naming a qube that does not exist even when the template has lost its badge, so the proposal
  layer and the command decide on the same facts and the hub learns nothing from which refused.
- An anonymous project's command that named a template that does not exist said "no the
  template 'NAME'"; it now says "the template 'NAME' does not exist" (and "the lead's template").
- `qmcp open` said "(0 min)" for a window under a minute, and the check's open-window line "0 min
  left": both now say seconds below a minute, as the window already did for the time left.
- `install.sh --anonymous`, on the install that turned the mode on, named every qube of the mode
  twice: its second stamping pass, which catches a qube the hub made meanwhile, now names only
  the ones it stamps.

### Upgrading

Install over 0.9.37. A share made before stays until you change it: `qmcp check` names it. The
window's project forms still list every template and show the command's refusal at OK. To roll
back, install 0.9.37 over this one.

## [0.9.37] — 2026-10-19

**A hand copy loses its owner badge.** A `qvm-clone` of a qube qmcp made copied its
`qmcp-owner_*` badge, so the hub could remove the operator's copy (often a backup): before the
gate held it, and after the operator accepted it. Now the hub can do neither to a copy made from
now on, unless its source is removed before the gate decides it; a qube restored from a backup
whose original is gone keeps its badge. A copy accepted before 0.9.37 keeps the badge it was
copied with: see below.

### Changed

- **BREAKING:** `qmcp.LifecycleAIManaged` (`qubes_remove`) refuses `remove` for a qube waiting
  for review (in AI space, with no `qmcp-id` label or one that is not its own UUID, other than a
  disposable Qubes made itself from a labelled disposable template) before the gate's pass
  holds it, as every create already refuses to build on one, on a strict read: "held for the
  operator's review".
- **BREAKING:** the gate's restore check decides the `qmcp-owner_*` badges of every qube waiting
  for review that wears one, once, right after it holds it (and on its next pass for one held
  already, such as a copy of a held qube, or one 0.9.36 held). It keeps them only for a proven
  restore: every qube's UUID and label read, the label names a UUID no qube has now, and no other
  qube carries that label. It records that in a dom0 feature, `qmcp-owner-kept`, set to the
  qube's own UUID, which a copy of it never shares. Any other qube (a copy names a qube that
  exists, or shares its source's label; a qube with no label; a failed read of its label or of
  another qube's, but one qubesd says is gone) loses them, and from then on only the operator
  removes it. A failed read of the qube's own tags, UUID or record leaves it undecided. A copy
  made while its source exists is held and decided within the gate's interval, normally about 15
  seconds; once it is decided, removing the source changes nothing, but a source removed before
  then (or before a failed decision is tried again) makes the copy read as a restore. A decision
  that fails is said on standard error (`qmcp gate` exits 3, or 1 when an anonymous project, or
  in anonymous mode the hub, is unsound), the hold stays on, and the next pass tries again. The
  gate leaves one audit line, caller `gate`, for each decision and each failed one (none for a
  qube removed meanwhile).
- **BREAKING:** `qmcp restored accept` takes off any owner badge the restore check did not record
  as kept for that qube, before it labels the qube, and says so in its output (its audit line is
  unchanged). `accept` and `reject` refuse a disposable that Qubes made itself from a labelled
  disposable template, unless it is held: it is not waiting for review. The window's Accept and
  Accept all texts say which badges stay.
- **Upgrading:** a copy 0.9.36 held is decided on the first pass after the install (if its
  source was removed meanwhile, it reads as a restore and keeps the badge). A copy accepted
  before 0.9.37 is labelled as its own qube and is never looked at again: it keeps the owner
  badge it was copied with, and the hub may remove it. Take that badge off by hand (`qvm-tags
  QUBE del qmcp-owner_...`); the audit log's `qmcp restored accept` lines name the qubes you
  accepted, except a `restored accept --all` run on 0.9.32 or earlier, whose one line names none.

### Fixed

- `tests/project_suite.py` started the lead seat with a line whose backgrounded shell, under
  bash (`/bin/sh` on Fedora and Arch), held the in-qube service's reply until the seat ended, so
  the start timed out after 60 s and the service's process-group kill took the status writer
  with it; under dash (Debian's) it returned at once. The seat now runs in a session of its own
  with no descriptor of the service's, its paths quoted (found on the reinstalled development box,
  on Fedora 44 leads).
- `tests/lead_seat.py`'s "the lead has no network" read QubesDB's `/qubes-ip`, which Qubes keeps
  when a running qube's netvm is cleared, so a lead that lost its network while running (as
  `qmcp project firewall --model-qube` leaves it) failed the check with no interface and no
  route. It now asks the kernel: no global address and no default route; its control probes a
  worker the same way.

## [0.9.36] — 2026-10-19

**AI removes only what qmcp created.** The hub and a lead can no longer remove a qube qmcp did
not create, such as one brought into AI space with `qmcp manage`; the hub asks with a revoke
proposal that also removes it, and the operator accepts.

### Changed

- **BREAKING:** `qmcp.LifecycleAIManaged` (`qubes_remove`) refuses `remove` from the hub or a
  lead for a qube that wears no `qmcp-owner_*` badge: "removing a qube qmcp did not create takes
  the operator's approval". Every qmcp create stamps that badge, a revoke takes it off, and only
  dom0 writes tags, so what it refuses is a qube the operator brought into AI space with none
  (`qmcp manage`, an accepted `qube-manage`), a qube revoked and brought back, and a qube from a
  release before owner badges; a hand `qvm-clone` of a qube that wears one copies it. The tag
  read is strict: a read that fails refuses. The hub has such a qube removed by a proposal the
  operator accepts: a `qube-revoke` with `remove` (below), or a `project-delete` it is a member
  of. The operator's own commands are unchanged.

### Added

- `qmcp revoke QUBE --remove`: revoke, kill, then remove the qube with its storage. Before it
  changes anything it refuses a qube outside AI space, a guarded qube (a gateway is one), a qube
  a project's record names as its model qube, lead, dump sink, approved template or worker
  network, a qube a model badge marks, a qube
  another qube (dom0 included) uses as its template, default disposable template or network, a
  qube a global setting (`qubes-prefs`) names, and a read of those that fails; `--no-shutdown`
  with it is refused. A remove that fails after the revoke (Qubes refuses more than this sees,
  such as a qube another qube's management disposable or GUI qube names) leaves the qube revoked
  and killed, and says it was not removed.
- `qube-revoke` proposals take `remove` (`qubes_propose_revoke`'s `remove: true`): accepting runs
  `qmcp revoke QUBE --remove`. The second tick says it removes the qube, and `show`'s plan names
  the refusals it can see (a read that fails there is no refusal). `remove` with `shutdown`
  false is refused at submit; a proposal stored before 0.9.36 reads back as itself.
- A `qube-manage`'s second tick no longer says the hub may remove the qube: it removes it only
  if qmcp made it.
- The window's Revoke form has a Remove tick, which says in red that the remove cannot be
  undone; with it ticked, OK refuses unless the window's last refresh read everything and none
  has run since the form opened, as for a form that grants (a plain revoke still runs on any
  view). The proposal pane names the option.

### Fixed

- The policy matrix's row for templates' updates no longer pins where they go: it asks the
  baseline without our file, so `QMCP_POLICY_BASELINE=/etc/qubes/policy.d` passes on a box
  installed with updates over Tor, and the row still fails when our file decides it (found on the
  reinstalled development box).
- `tests/seat_suite.py` and `tests/redteam_suite.py` report the checks on `QMCP_SEAT_GUARDED` as
  NOT-RUN when no guarded qube of that name is listed, as on a box set up by the README, which
  guards no router; before, the seat suite failed them and the red-team suite passed its two
  without testing a guard. The seat suite tests the redaction of a guarded qube's network only
  on a network that is neither none nor an enrolled gateway.
- README: the qubes-devel thread reviewed the May 2026 design, which has changed since.

## [0.9.35] — 2026-10-18

**What the reinstall rehearsal left.** An export says which qubes wait for review, the gate's
timer removes the in-qube and call lock files of a qube removed by hand, the in-qube services
item no longer calls a newer version older, and the README says what an update and a restore do
to windows and proposals.

### Changed

- `qmcp export` names on standard error every qube waiting for review (held, or not yet held)
  and says to accept or reject it before backing up: after a restore every AI qube is held
  alike, and `restored accept --all` takes a qube held before the backup (a hand `qvm-clone`)
  with the rest. A qube whose tags or label cannot be read is named as not known, and a review
  that cannot be read at all is said so, never "nothing waits". The export is written either
  way and exits 0. The window's Export form says the same.
- Each pass of the gate's timer also removes, for a name qubesd no longer lists, its in-qube
  writer lock (`/run/qmcp/inqube-<name>.lock`) and its call slots, acting lock and acting
  turnstile under `/run/qmcp/calls`, each under its own lock taken without waiting. It never
  removes a counter (`<caller>.refused`, the caller's day of the audit budget), the hub's
  call files, or anything under `/run/qmcp/calls` while `/etc/qmcp/hub` does not read; a list that
  does not read, or reads without dom0 (then it is not qubesd's list), removes nothing, and a
  list wrong some other way costs nothing, since only a free file is removed and every taker
  checks its file is still the one at the path. A FIFO or another file that is not a
  regular file is left, never opened in a way that waits.
- The in-qube writer lock is made 0640 in the `qubes` group, so the gate's user can open it
  to remove it; a prepare or install that finds its file removed once it has the lock opens the
  path again, and one that finds the lock held tries it 5 times, 0.1 s apart (about 0.4 s),
  before it says another prepare or install is running, since the sweep holds it for a
  moment. A lock an earlier version made (root's, 0600) stays until boot: the gate's user
  cannot open it.
- A call's concurrency slot files under `/run/qmcp/calls` are made as every other shared lock
  file: 0660 whatever the service's umask, and never through a link, so a `--gate-user` other
  than the services' user can open them to remove them. A slot an earlier version made 0600
  may stay until boot when the gate's user is not the services' user, which cannot open it.
- The README's "Updating" says the installer seals every open window before it installs the
  policy, so `qmcp open` it again afterwards; its backup section says to accept or reject held
  qubes before exporting, and that pending proposals are not exported (the hub submits again
  what it still needs).

### Fixed

- `qmcp check`'s in-qube services item said "an older version" for any label that is not the
  installed version, which after a rollback names a newer one; it says "another version of
  them than the installed one", and the README and the refresh unit say the same.

## [0.9.34] — 2026-10-18

**What the audit round's last gates and the development box left.** The installer and
`qmcp check` judge the operator files as the dom0 user reads them, a name that does not exist
costs what a hidden project's qube costs, a refused call's audit line no longer follows a qube
out of the caller's reach, and a retired lead's lock files go with it.

### Changed

- `qmcp check` has an "operator files" item: it fails on a file under `/etc/qmcp` that is not
  a plain file, that not every user can read, or that every user can write, and names
  `sudo chmod 0644 FILE`. It judges the mode, so a check run as root fails on it too.
- The installer sets every operator file under `/etc/qmcp` that is a plain file (the ten the
  library lists) to 0644, and its closing
  `qmcp check` runs as the gate's user (the dom0 user), not as root.
- A refused call's audit line is placed by its caller and by the qubes its service judged
  within the caller's reach (or created), and records `<out-of-reach>` for every other qube name
  in the keys the line is about: a qube out of reach, a name that does not exist, a name refused
  before it was judged (a create's proposed name inside the caller's space and a spawn's `netvm`
  are kept as given). A qube refused for its state (guarded, stopped, held) that wears no slot badge, such as
  a template or a gateway, is still named, and places nothing. Successful calls, refusals of
  qubes in reach and the operator's commands are placed as before.
- A lifecycle call judges its qube before the action's value: an action that is not one, on a
  qube out of reach, now answers `not found` instead of listing the valid actions (an action that
  is missing, empty or not a string is still refused first).
- Each tag read of a name the caller chose (the scope checks and the audit's placement reads) is
  followed by one more read of the same method, on a qube
  that does not exist after a read that found its qube, on dom0 after one that did not, so a
  missing name costs what an existing one costs. One more qubesd round trip per such read. qmcp
  refuses to create a qube under the name the second read takes for a missing one,
  `qmcp-no-such-qube`.
- Removing a lead (`project delete`, `project lead --remove`, a new lead with the old one
  removed or kept) removes its lock files under `/run/qmcp/calls`, but one a call holds then,
  and all of them when its calls outlast the wait, which the report says; every taker of a qube's or a caller's lock checks that its file is
  still the one at the path. Its `.refused` counter stays.

### Fixed

- The `tee` line of the note for upgrading from 0.9.32, `echo off | sudo tee
  /etc/qmcp/audit-keep-days`, made the file 0600 when it created it
  under dom0's umask 0077: root's check and the timer read it, `qmcp check` as the dom0 user
  failed on it and `qmcp settings` showed `-`. This install sets it to 0644; on 0.9.33,
  `sudo chmod 0644 /etc/qmcp/audit-keep-days`.
- The README's setup wrote `/etc/qmcp/birth-egress` the same way; it now uses
  `sudo qmcp settings set --birth-egress`.
- From the hub, a refused call naming a hidden project's qube took about 1 ms longer than one
  naming a qube that does not exist; qubesd answers a tag read of a missing qube about 0.2 ms
  sooner, `tag.Get` (a lead's scope checks) as `tag.List` (the hub's, and every placement read). With the balanced reads the hub's two
  were not told apart on the development box, pooled: -0.11 ms under the hourly cap and -0.07 ms
  past it (195 and 480 pairs; the two runs past the cap were each told apart, by about 0.3 ms in
  opposite directions). A hub call measured about 1.5-3.5 ms slower than in 0.9.33 (passes hours
  apart, not interleaved).
- The offline suites remove every temp directory they make, after a failure too, and the
  crash-point harness closes a simulated death's lock files on every path out of a run. The test
  fixtures leave the operator files 0644 under any umask, as the installer does.
- A test of a lead call refused after its lead was removed waited exactly as long as it slept,
  and failed in 2 of 47 full runs under load (the intermittent failure); it now waits 5 s.
- Removing a qube (the lifecycle service, a create rolled back, a disposable qmcp disposes of,
  `project delete` and lead changes) removes its lock files under `/run/qmcp/qubes`, never
  waiting for one; every pass of the gate's timer removes the free ones of names qubesd no
  longer lists (a disposable Qubes removed after a kill, a qube removed by hand), which the box
  showed left behind by the hub's disposables (three in one pass).

## [0.9.33] — 2026-10-18

**The audit round's low findings, audit-log rotation and retention, and audit-log modes.** The
audit log now rotates itself and removes old rotated files by age; the install, and each project,
can keep its lines in RAM or write none. Besides that: two Qubes dialogs closed to AI space, in-qube
services that stop what they started, MCP replies that say what happened, and fixes to the
commands, the window's forms and the gate's reports.

### Added

- **BREAKING:** `qmcp-audit.timer` runs `qmcp audit rotate --auto` as root every hour, and
  removes rotated logs older than 90 days by default. An install updated to this release starts
  removing them within the hour, with nothing asked. To keep them, write the setting before
  installing (0.9.32's `qmcp settings set` has no option for it, and the installer leaves the
  file alone): `echo off | sudo tee /etc/qmcp/audit-keep-days`, or a number of days; after the
  install, `qmcp settings set --audit-keep-days` changes it. The run rotates
  `/var/log/qmcp-audit.log` when its first line is from an earlier UTC day (and it holds more
  than the last rotation's anchor) or does not parse, or when it is past 32 MiB, with the same
  anchored rotation as `qmcp audit rotate`. Then it removes rotated logs whose name's time is
  more than keep-days old, judged by age only, never by size, so a flood cannot push older lines
  off the disk. A rotation leaves its anchor; a removal leaves one line, as caller `rotate`, on
  the install's chain, naming the files (the first 32, and how many more); a run that did
  neither writes nothing. In mode ram or none the log is not rotated, and old rotated files are
  still removed. Before, rotation was by hand only, and only `uninstall.sh --purge` removed a
  rotated log.
- The RAM chains are bounded by size, unlike the log on disk: the same hourly run rotates a RAM
  chain past 8 MiB and removes the oldest rotated RAM files while the files under
  `/run/qmcp/audit` together hold more than 64 MiB. A live chain is never removed. A flood can so
  push earlier RAM lines off; a reboot clears them all anyway. `qmcp audit status` lists the
  rotated RAM files with the chains.
- Keep-days: `sudo qmcp settings set --audit-keep-days N|off` (1 to 36500, default 90), in
  `/etc/qmcp/audit-keep-days`, also in the window's Edit settings form. A file that does not
  read, or holds neither a number of days nor `off`, removes nothing, and `qmcp check` fails on
  it. `qmcp check` warns when keep-days is `off`, and, in mode disk, when every principal's full
  daily budget (about 400 bytes a line) for that many days would not fit the free space under
  `/var/log`.
- `install.sh --audit-log disk|ram|none` sets where the install's audit lines go
  (`/etc/qmcp/audit-mode`): `disk`, the log as before and the default; `ram`, a hash chain under
  `/run/qmcp/audit`, gone at shutdown; `none`, no line at all. A file that is there but does not
  read, or holds another word, counts as ram (a project set to `off` still writes none), and
  `qmcp check` fails. A change of mode leaves one line on the less private of the two; leaving
  disk, the installer says that the lines already there stay. An update without the option keeps
  the mode.
- **BREAKING:** `sudo qmcp project audit LABEL|SLOT disk|ram|off`, and the project's Audit log...
  form in the window: where one project's lines go, switchable while it runs, under both project
  locks. A line belongs to a project when its caller is the project's lead, when a qube it names
  wears one of the project's slot badges, or when it names the project. The badges are read before
  the call acts and again after, so a removed qube and a created one both count; before it acts,
  only the request key the service acts on is read (`name` for a property, feature or lifecycle
  call, `template` for a spawn or a disposable spawn, `source` for a clone), never another key the
  caller sends. The line takes the most private mode of the install's and of every project it
  belongs to. A line that belongs to one project only, logging to RAM, goes to that project's own
  chain under `/run/qmcp/audit`; a line of several projects goes to the install's RAM chain. A
  line whose project cannot be worked out (a badge read that failed, records that do not read, a
  slot badge with no record) goes to the install's RAM chain (nowhere in install mode none), never
  to disk. A switch leaves one line on the install's chain naming the slot, never the label;
  switching away from disk says that the old lines stay on dom0's disk and that deleting a file
  there is not erasing it. A line that goes nowhere is counted, capped and spends its caller's
  budget like any other (in install mode none, where every line goes nowhere, nothing is counted).
  The room asked for is the room on every chain the install may write, whatever the line's own
  place. The mode is the record's `audit` key, written only for `ram` or `off`; an older release
  refuses a record holding it, so set every project back to `disk` before rolling back.
- A line kept more privately than the install's mode pays what an install line pays: the
  install chain's lock and tail read, and a durable 512-byte write of zeros to
  `/var/log/qmcp-audit.log.pad` (in mode ram, beside the RAM chain). Without it, the time a
  refused call took could tell a principal that a name it cannot see belongs to a project logging
  to RAM or nowhere; past a caller's hourly cap neither kind writes anything. Measured on the
  development box, with the hub's refused property sets naming the lead of a project with audit
  off, ram or disk: past the cap, off against disk and ram against disk could not be told apart
  (paired median differences -0.06 ms and +0.12 ms, 240 pairs each); under it, ram against disk
  could not either (+0.12 ms, 285 pairs), and off against disk came out 0.41 ms slower for disk
  over 285 pairs, at the edge of what the probe resolves (the first 75 pairs told them apart, a
  replicate of 150 did not). Only the hub's refused calls were timed. In the same pass, a refused
  call from the hub naming a hidden project's qube took about 1 ms longer than one naming a qube
  that does not exist, with the same reply, in every run, because qubesd reads an existing qube's
  tags more slowly than it refuses a missing one; a hidden project's names come from a random
  label, so this confirms a name the hub already has rather than finding one. The project
  records that decide where a line goes are read for every line, whatever its names, unless a
  badge read failed (the line then goes to RAM). The pad file never grows and holds nothing of any
  line; `uninstall.sh --purge` removes it.
- `qmcp audit status [--json]`: the install's mode, keep-days, the log's size, the rotated files,
  the RAM chains and their rotated files, the free space under `/var/log` against the 64 MiB floor
  (judged there in mode disk; the floor is also judged on the RAM chains' tmpfs in modes disk
  and ram, which this does not show), the room a
  full budget needs, and the lines today against its budget of every caller with a counter. A
  value that does not read is null, never 0. The window's Audit tab shows it as a gauge (level
  bars for the free space and each budget) from its first good read; after the first complete
  refresh it changes only on a complete refresh.
- `qmcp check` items: `audit mode`; `project audit modes`; `dom0 journal`, a warning while any
  mode is not disk (or the records do not read) that dom0's journal still keeps every qrexec call,
  with the command that makes journald volatile, which qmcp does not run; `audit chain in RAM`,
  each RAM chain verified; `audit timer`, which fails while `qmcp-audit.timer` does not run;
  `audit retention`, which also warns when a `qmcp-audit.log.rotating` file shows a rotation
  stopped part-way (the next rotation takes it over); `unfinished dump sinks`, a qube under the
  default sink name of a project whose record names no sink, wearing no dump badge, which a
  `qmcp project dump` that died part-way leaves. `settings --json` gains `audit_mode` and
  `audit_keep_days`, and `project list` rows `audit`.
- The first call of a caller withheld in an hour (the cap on calls that changed nothing, and on
  kills past the budget) or in a day (the budget) leaves one `qmcp.calls-capped` line where the
  caller's own lines go (its project's, for a lead; none when that project's audit is off), never
  where a qube the withheld call named would send it. Before, qmcp's only trace was the counter on tmpfs,
  which a reboot or an `rm` clears.
- **BREAKING:** `qmcp export` carries keep-days and the install's audit mode. `qmcp import` takes
  exports with or without them, writes keep-days when the export holds it, and says when the
  export's mode differs from this install's (the mode is the installer's to set). An export from
  this release does not import into an older one.
- `qmcp guard --only-in-ai-space` refuses a qube outside AI space instead of adding it, guarded.
  The command's default is unchanged; the window's Guard always sends it.
- In normal mode the window offers Unblock (`qmcp project unblock p00`) on the hub, or on a p00
  or AI-space qube no anonymous project owns, still wearing `qmcp-blocked` or `qmcp-stopped`
  (left from anonymous mode).

### Changed

- **BREAKING:** the rulebook denies `qubes.StartApp` and `qubes.GetImageRGBA` from AI space to
  every target, `@default` included. Before, to any qube the rulebook did not already refuse,
  both fell to Qubes' own policy, which asks: an allowed GetImageRGBA hands over any image the
  target can read, and nothing in AI space needs either. `qubes.OpenInVM` and `qubes.OpenURL`
  keep Qubes' dialog, named as residual risks. `qmcp check`'s `policy precedence` item checks 54
  claims, these two added.
- **BREAKING:** the hub's firewall-write denies for a lead (A8) sit above the open window's lines
  (A6b), so a qube that wears a lead badge and an open window's firewall badge keeps its firewall
  the operator's; before, the hub could write it.
- **BREAKING:** the in-qube services. `qmcp.RunInAIManaged` runs a command in a session of its own
  and, at its timeout, kills the whole process group, not only the first process; before, a
  shell's children ran on. After the kill it waits at most 5 s more for the output pipes, so a
  descendant that left the group no longer holds the reply. A timeout that is not a whole number
  from 1 to 86400 seconds, or a `stdin` that is not a string, is refused. `qmcp.CopyToAIManaged`
  takes its timeout from the caller (default 300, a whole number from 1 to 86400) and kills the
  copy's process group at it, with the same bounded wait after; refuses a target that is not a
  qube name, or is `dom0`; refuses a relative path; and passes `--` before its arguments. Before,
  it waited a fixed 300 s and passed the target to `qvm-copy-to-vm` as given. Installing this
  release updates dom0's copy of the services only, so `qmcp check` warns on every template and
  standalone qmcp runs commands in until it carries the new services. The refresh timer writes
  the new services into each prepared one that is running, within about a minute; it never starts a halted
  one and skips one that is stopped, blocked or held. For a halted one, run `sudo qmcp template
  prepare QUBE` (it starts the qube and shuts it down again), or let the timer reach it the next
  time it runs. A qube built on a template gets the new services once the template has shut down
  and the qube restarts. Until then the old services answer, without these limits.
- **BREAKING:** `qubes_run`, `qubes_copy` and `qubes_run_disposable` take a timeout of 1 to 86400
  seconds; another integer is refused by the schema. A call that gets no answer within its
  timeout plus 30 s gives `"no answer within N s; the work in the qube may have run, or may still
  be running"`. The MCP server's cap on any wait is a day plus 60 s, so it never gives up before the
  service in the qube. Before, it gave the opaque refusal, which reads as "nothing ran".
- **BREAKING:** `qubes_copy` sends its timeout to the service, and a target that is not a qube
  name gets the opaque refusal without any call being made, as a bad source does.
- **BREAKING:** `qubes_firewall_set` answers `{"ok": true, "reloaded": false, "warning": ...}`
  when the rules were saved and the reload failed. Before, it answered `ok: false` for rules that
  were in force. A ruleset qubesd refuses gives `"firewall rules refused by qubesd"` (nothing
  changed); qubesd's text is not forwarded. qubesd 4.3 answers a ruleset it cannot parse with an
  empty reply and exit status 0 (the exception goes only to its journal), and before, that empty
  reply read as success: `ok: true`, with the rules unchanged. The hub now reads an empty reply
  with exit 0 from any Admin API call it makes (the firewall's Get, Set and Reload) as a refusal,
  never a success.
- **BREAKING:** `qubes_run_disposable` reports `teardown: "not started"`, at stage `start`, when
  dom0 refused the start before acting (no room on the audit log, the caller's budget spent, or
  its counter unkept) and the disposable reads halted, and still does 10 s later (a qube Qubes is starting reads
  halted too): it is left halted, and no kill is spent on
  it. A preloaded disposable, running already, is killed, and `teardown` says how that went.
  Before, it was killed and reported as such.
- **BREAKING:** the MCP server drops a call that has not started yet when the client sends
  `notifications/cancelled` for its id, and answers nothing for it; a running call is not
  interrupted. Request ids `1` and `"1"` are different. Calls still queued at EOF are answered,
  within the end-of-input grace (600 s).
- **BREAKING:** `qmcp check`'s `gate timer` item is there in normal mode too, and fails while
  `qmcp-gate.timer` is not running: the timer also ends open windows and holds restored qubes.
  Before, a normal-mode install could have no timer and a green check.
- **BREAKING:** `qmcp open --for` and `qubes_propose_open`'s `for` refuse anything around or after
  the duration, whitespace included. Before, the text was stripped and only its start was read,
  so `30m` followed by anything, a line break included, passed: a proposal could show a `for`
  that said more than the duration that ran.
- **BREAKING:** `qmcp template prepare` exits 1, naming `qvm-shutdown` and `qvm-kill`, when it
  prepared a qube it had started and could not shut it down again (a prepare that fails exits 1
  with its own error). Before, it reported "shut down again" whatever happened.
- **BREAKING:** `qmcp template install` refuses a template with an open window ("seal it first"):
  the window's expiry would kill it part-way through the install. The window's form refuses it
  too.
- **BREAKING:** `qmcp migrate --apply` refuses before reading anything when not run as root.
  Before, it could apply the badges and then fail to retire the flag that says how to read them.
- **BREAKING:** `qmcp restored accept --all` no longer says "nothing is held" while a restored
  qube cannot be read: it names that qube, accepts the ones that read and exits 1. It leaves one
  audit line per qube it accepted or failed to accept, with that qube's outcome, one more naming
  the qubes it could not read, and one naming none when nothing is held, where before it left one
  for the command. The window's Accept all held refuses while any restored qube cannot be read.
- The window's Guard sends `--only-in-ai-space` and stays on during or after a failed refresh, as
  Seal, Revoke and Reject restored already did. Before, Guard on a qube revoked since the view was
  read added it back to AI space, guarded.
- **BREAKING:** `qmcp audit rotate` by hand refuses unless run as root (`--path` included;
  0.9.32 checked no user, so anyone who could write the log's directory could rotate it), and
  rotates the install's own chain:
  the log on disk, or its RAM chain in mode ram; in mode none, or with a mode that does not read,
  it refuses unless given `--path`. `qmcp audit verify` and `tail` read the install's chain by
  default. `qmcp check`'s `audit log` item applies only in mode disk, and the chain on disk is
  verified while it is in use or still there. A broken chain's message says to keep the file and
  rotate, so a later break is not hidden behind it.
- **BREAKING:** the 64 MiB floor is judged on every chain the install may write: the log's disk
  in mode disk, and the RAM chains' tmpfs in modes disk and ram; mode none has none. The services
  ask it for every line, whatever its own place, so a refusal for room never says where a line
  was going, and `qmcp check`'s `audit room` fails on either. Before, only `/var/log` was judged.
- The version the MCP server reports (its `serverInfo`) comes from the tree's own
  `pyproject.toml` first and from installed metadata after. Before, a checkout run beside an
  older install reported the installed version.
- `qmcp gateway set` with `--updates` and the installer's `--updates-via` tick leave an audit
  line that says `updates` (every gateway enroll and set line now carries the key), and an
  anonymous-mode stamp that turned the mode on or stamped a qube leaves one. The stamp and the
  mode file are written under one hold of the gate's lock (stamp, mode file, stamp again), so a
  gate run cannot judge in between and stop the hub for a qube not yet stamped.

### Fixed

- The crash-point tests run under dom0's default limit of 1024 open files: they closed none of
  the locks their simulated deaths left open, about 5,500 over a run.
- The audit log: a write cut short (a kill, a full disk) left a last line with no newline, and the
  next record was glued onto it and lost with it; the next record now starts a line of its own.
  Rotation renamed the log aside and then created the new one, and a writer in that gap made a
  fresh log from the start of the chain, unanchored; the new log is now written under a temporary
  name and renamed over the old one, so the name is never empty. A caller's call counter and the
  dropped-lines marker were truncated before being written, so a failure in between read as a
  fresh day, or left a marker that does not read; both are now written over and then cut to
  length, and readers take their first JSON value. A set of a property or a feature that raised
  after qubesd applied it was capped as a call that changed nothing; it is logged as a change
  unless the value read back is not the one set.
- Pending kills the gate's timer drops (the qube gone, the hub, another qube of that name now, one
  restarted since its seal, or no longer a qube a seal can take) leave a line on the chain; a
  retry that fails again leaves none, and `qmcp check` fails until the kill is made or dropped.
- dom0 services: a spawn, clone or disposable spawn works out the birth network again under the
  create lock and refuses when it changed meanwhile ("the template's network changed while this
  call waited; try again", or the source's, or the disposable template's), and a spawn checks
  its private-volume size against the cap again there. The event stream checks again, when its
  window ends, that its caller is still the hub, so a hub the gate stopped or a restore held
  while it listened gets nothing. A new qube's badges come off with every other badge first and
  `qmcp-guarded` last.
- The restore hold judges a qube again under its lock: an accept that ran while the hold waited
  keeps it accepted, and a hold put on in that moment comes off again with a line saying so.
- The anonymity gate: a template held for review read as sound (the hold denies its updates), so
  an accept was followed by a stop; its updates are now judged as they will be once accepted. Its
  desktop notice and the line after a command said "stopped" for a project when its blocks did
  not all land, and for the hub when none did; they now say "could NOT stop". `project unblock`
  reports a qube that cannot be looked up as not unblocked; in normal mode, `project unblock
  p00` names the qubes whose tags do not read. A heartbeat dated more than a second ahead of the
  clock is stale, not fresh. A held lead or model qube is the restore item's warning, not a
  project failure. A hidden project whose router network cannot be read is reported (an error in
  `qmcp check`, a warning at create) rather than passed as not shared. A kill made again after
  the run's wait now says it ran after the first kill.
- `qmcp manage` on an open guarded qube takes the window's badges off while it is still guarded,
  so the expiry pass never sees a managed qube that is open; a failure says to seal it. `qmcp
  seal` says, for a window with the firewall half, that firewall rules the hub wrote through the
  window stay.
- Proposals: an accept whose check for a hidden project's qube cannot read leaves the proposal
  pending and runs nothing; before, it closed it as failed. Expiry is judged under the store's
  lock and the decision stamped when written, not at the time the accept started. A mark that
  cannot be removed after the decision is written no longer turns an accepted proposal into a
  failure. A lock file that cannot be opened is said as such. `proposal show` of a hidden project
  computes no before, after or plan from its record. The second tick's text no longer carries a
  transient read error, so two reads that fail give the same digest.
- `qmcp project edit` checks only the templates and networks it adds; before, an entry that no
  longer qualified refused every edit. `qmcp project dump` refuses a leftover sink under a
  `-dump` name with no dump badge in words that say what it is.
- `qmcp settings set` and `qmcp import` print what they wrote before a failure part-way, instead
  of "nothing was changed". `settings set` refuses a birth-egress gateway that cannot be looked
  up rather than calling it missing. `qmcp import` checks the export before this install's
  records, writes the records last, and may be run again over a partial import of the same file.
  An export's caps take ASCII digits only. JSON nested past the parser's depth is "not JSON".
- The window: the forms named here now refuse before OK more of what their commands refuse, as
  far as the view shows it (New project, Edit project, Change lead, Dump sink, Add to AI space, the lead's
  model qube and firewall, Template install, birth egress, and Change gateway and Enroll, which
  refuse a held gateway). Qubes held for review are left out of the lists of the lead's
  templates, the hub's own qubes, approved templates, qubes outside AI space, birth egress and
  model qubes. Change lead and Remove lead are off while the lead is held, and Open on a blocked
  or hidden qube. A qube outside AI space wearing an open window's badge is under Needs
  attention, where Seal takes it off. A gateway label the field would show escaped is shown
  beside it, so an edit no longer sends the escapes as typed. Before the first read, the tree
  and the Settings tab say "not read" rather than "missing" or "no hub".
- The dom0 library's text reads (the operator files, the records, the audit chain, the version
  file) no longer raise on a byte that is not UTF-8: the file reads as unreadable, a chain line
  that does not decode is a break at that line, and a test refuses a new text-mode `open()` read
  that does not handle it. A qube's power state that cannot be read is no longer taken for halted
  while a remove waits for it to stop. The MCP command line writes a lone surrogate in a result as
  its escape, not a traceback.
- Comments and tool descriptions corrected: the installer's header (it seals every open window),
  the seal and gate units' exit statuses, the in-qube services' callers, and the tools' scopes,
  copy routes, a clone template's network and an anonymous project's second lead name.

To roll back: set every project back to disk (`sudo qmcp project audit LABEL disk`) and copy out
the RAM chains under `/run/qmcp/audit` you want to keep, since `uninstall.sh` removes `/run/qmcp`
and them with it; run this release's `uninstall.sh`, then 0.9.32's installer. 0.9.32 ignores `/etc/qmcp/audit-mode` and
`/etc/qmcp/audit-keep-days`: it writes every line to disk and removes no rotated log.

## [0.9.32] — 2026-10-17

**The audit round's window findings, and limits on what one principal can put on the audit log.** A window
that came back on from the view taken before a change; a failed read that
turned off the commands that only take authority away; a delete that removed
qubes its plan never named; Manage described as a maintenance window where it
stops an anonymous project; a window closed mid-change that left a completed
change recorded as failed; the window killing its own gate run part-way;
and one compromised principal filling dom0's audit log until every lead's
changes were refused. The
low findings and the docs follow in 0.9.33.

### Changed

- **BREAKING:** `qmcp project delete` keeps a qube wearing the slot's member
  badge that is also a member of another slot, or is a template, a disposable
  template, a gateway, a model qube, a guarded qube, a dump sink or the hub:
  it loses only the slot's badges, with a record or without. One whose tags or class do not read is left as it is, and the slot
  stays in use until a run reads it. Without `--yes` the plan names the qubes
  the delete removes, keeps and strips, with or without a record; before, a
  slot with no record printed a fixed sentence, and every delete removed every
  qube in AI space wearing the member badge but a lead. A hub's
  `project-delete` proposal shows that plan in its second tick (not for a
  hidden project, whose delete the hub cannot name).
- The dom0 services log a principal's calls that changed nothing (refused,
  failed, or a feature, or a property set explicitly, set to the value it
  already has, which still answers ok) up to 60 in each clock hour (UTC) for each caller, and count the rest in
  `/run/qmcp/calls/<caller>.refused`; `qmcp check` warns ("calls not
  logged") until the operator removes the counter or a reboot clears it. A
  failed create that made a qube, or may have, is always logged.
  Before, a compromised hub could fill `/var/log` to the free-space floor
  with refused calls and stop every lead's changes.
- **BREAKING:** each principal may put about 20,000 lines a day (UTC) on
  the audit log for calls that changed something; past that its
  state-changing calls, but a kill, are refused before they act ("refused:
  this caller's audit budget for today is spent"), counted in the same file,
  and `qmcp check` warns ("audit budget spent"). A counter the services
  cannot keep refuses that principal's changes too ("refused: this caller's
  audit counter cannot be kept") and fails `qmcp check`. One compromised
  principal spends only its own share; before, real changes at full rate (a
  label set back and forth) could fill the disk to the floor and stop every
  lead. Past the budget a kill still acts, since it only takes authority
  away, but its line falls under the hourly cap: past both limits a kill is
  counted rather than logged, the one change that can happen without its own
  line. A
  malformed `klass` or `label` is refused as such rather than as an internal
  error.
- The window keeps Seal, Revoke and Reject restored on after a read fails:
  they only take authority away, and their commands decide for themselves
  (Revoke on a qube that left AI space since the view was read still sets its
  default disposable template to none and, unless told not to, kills it if it
  runs).
  Every other change is off from the moment a refresh starts until it reads
  everything, after a change as well, and a form opened on an older view
  refuses at OK unless it re-checks what it shows (the three above run on
  any view). Before, the
  buttons came back on from the view taken before the change, so a second
  edit could approve again a template the first had just taken away. The
  status bar says first what stays on: the failure's own text came first
  before, and the bar cut the line before it said changes were off.
- Manage on the model qube of an anonymous project says in red that it stops
  the project (the gate needs that model qube guarded), and the details pane
  says so; before, the form called it a maintenance window.
- The window asks before it closes while a change runs. `qmcp` no longer fails
  on a report nobody reads any more: a command whose window closed records
  how it really ended on the audit log, and exits with its own status, where before a long report raised on
  the closed pipe and the line said the completed change had failed.
- The window stops waiting for `qmcp gate` and `qmcp check` at 120 s but no
  longer kills them, since both act; before, a slow run was killed part-way
  through stopping a project.

## [0.9.31] — 2026-10-15

**The audit round's medium findings, second half.** A qube moved or promoted
while it runs; a disposable left running after the hub was told it was gone; a
gate that judged nothing while the project records did not read; an audit log
that a full disk silenced; a hub proposal that could reach the template the
operator's own qubes run on. The window's findings follow in 0.9.32, the low
ones and the docs in 0.9.33.

### Changed

- **BREAKING:** `qmcp project move` refuses a qube that is not shut down (it
  runs, is paused, or its power state does not read) whenever it changes slot,
  except between p00 and no slot, which are both the hub's; so do a lead's
  promotion by `qmcp project lead` and `qmcp project create --lead-promote`,
  before an old lead is touched. Nothing is killed: a kill loses what is being
  written, so the command says to shut the qube down first. Before, whatever
  ran in the qube went on in its new place with that place's reach. Such a
  move first puts `qmcp-blocked` on the qube, which the rulebook refuses every
  call into, and requires it to read Halted for 10 s (a start admitted just
  before reads Halted while Qubes prepares it); only then do its slot badges
  change, and the block comes off last. A start that shows meanwhile refuses
  the move; one that lands after the badges changed undoes it. A promotion
  puts on no block and reads the power state once, after the badges change: a
  start that shows by then gives the qube back its place, and what the command did before
  stays done (an old lead it removed or kept), which it says; a promotion also
  reads its template again under the locks. The window's move form and lead
  forms say so before OK.
- **BREAKING:** an accepted `qube-manage` (the hub's proposal) refuses a
  template or disposable template that any qube the hub does not operate is
  built on (one outside AI space, or a guarded one: a model qube, a gateway, a
  guarded disposable template), directly or through a disposable template, and
  refuses when that cannot be read: the hub would have root in what they run.
  `show` names up to eight of them. `qmcp manage` does not refuse such a
  template.
- **BREAKING:** the dom0 services refuse every call that would change
  something, before it acts, while less than 64 MiB is free under `/var/log`
  ("refused: dom0's audit log has no room"), so no service changes anything
  without its audit line; a kill goes on (it only takes away), logged only when
  dom0 accepted it, and the operator's commands and the timers are not
  refused. A refusal made before the caller is known to be a principal (a
  full call slot, a request too large, a caller that is no principal) is no
  longer logged, nor is the floor's own refusal or a kill refused below the
  floor: none changes anything, and
  logging the first let anything that can make the call fill the log. An audit line that cannot be written is counted in
  `/run/qmcp/audit-dropped`; `qmcp check` fails on that marker ("audit lines
  lost") until the operator removes it (a reboot clears it too), and on the
  free space ("audit room").
- **BREAKING:** `qmcp restored reject` refuses the hub, and refuses any qube
  while `/etc/qmcp/hub` does not read. The hub is the hub by that file, not by
  a badge, so a reject took the gate's stop off it and left it a caller. Accept
  a restored hub instead: the hold lifts and any stop stays. The window does
  not offer Reject for the hub.
- **BREAKING (MCP):** `qubes_run_disposable` answers `ok: true` only once its
  disposable is read back halted or gone. It retries a kill dom0 refuses as
  busy, waits for a start that has not made its domain yet, and gives up after
  one deadline of about 120 s; every failure after the spawn carries
  `"teardown": "killed"`, `"failed"` or `"out of reach"` (dom0 answered "not
  found" before anything showed it was down, which is also its answer once a
  qube left the caller's reach) with the disposable's name. A server that
  leaves with `qubes_run_disposable` calls still running, 600 s after its input
  ends or at once on SIGTERM or SIGINT, kills their disposables first (those
  whose name it knows) and reads them back, within 120 s (30 s on a signal);
  one it could not confirm is named on its standard error. A qmcp reply that
  arrived whole is kept even if its client exits late (an Admin API reply then
  has no exit status, and is refused). A create that ran its whole timeout
  (`qubes_run_disposable`, `qubes_spawn_disposable`, `qubes_spawn`,
  `qubes_clone`) says a qube may exist, never the opaque refusal.
- **BREAKING (MCP):** the MCP server's client (the hub's and each lead's)
  reads a reply up to 16 MiB and answers
  `{"ok": false, "error": "reply too large"}` past it, killing the call; the
  qrexec client's own stderr is not kept. A large reply could exhaust the
  memory of the hub's or a lead's server.
- When `projects.json` does not read on a second try, the anonymity gate
  blocks every project member, lead and hub wearing `qmcp-anon` that is not
  blocked yet (the qubes AI space acts through; templates and model qubes are
  guarded, and a blocked hub reaches nothing), turns their autostart off, kills
  none, names any qube whose badges do not read, audits it and
  notifies; `qmcp project unblock` clears each project once the
  records read. Before, it judged and blocked nothing, and the hub kept
  operating. A run that cannot take the gate's lock or list the qubes blocks
  nothing and says so; the next run tries again.
- A hidden project that takes a disposable template the hub could see says so
  in a warning: the template leaving the hub's list tells the hub that a
  hidden project uses it. Listed under the residual risks.
- **BREAKING:** `qmcp manage` (the operator's and the hub's proposal) refuses
  any qube wearing lead badges, the recorded lead included, and one wearing a
  project's member badge without being a managed qube of that slot: the
  rulebook routes on badges, so managing it handed the hub what they route to.
- `qmcp revoke` takes lead badges off a qube that no project's record names as
  its lead, with every other badge, as for any qube; `guard` and `open` refuse
  such a qube and point to revoke. Before,
  every lead badge holder was refused with advice that removed the real lead.
  The recorded lead is refused by its project's name; while the records do not
  read, revoke goes on and guard and open refuse.

### Fixed

- The expiry pass seals an expired window on a qube whose tags do not read,
  when its record has run out or does not read; one with time left or no
  record is still only reported, and one whose record is a pending kill is left
  to the kill's retry.
- A lead cloned from a qube, a promoted lead and a dump sink refuse a template
  that is held for review or waits for it (its label is not its own); a clone
  and a promotion read the template again under the locks, and a new project's
  sink is checked before its lead is made.
- The second tick of a `qube-manage` names the anonymous projects the gate
  would stop, judged by the gate on the fleet as the manage would leave it,
  not only the projects that list the qube; a judgement it cannot make is
  said.
- A test pins that a fresh lead, a standalone lead, a cloned lead and a dump
  sink have their network set before their first badge.

## [0.9.30] — 2026-10-15

**The audit round's medium findings, first half.** Dialogs into a hidden
project from the rest of AI space; operator commands that a busy hub could
hold off a lock; a lead's removal that its own calls could outlast; and
windows that a failed read, a hand-written badge or a failed kill kept open.
The other medium findings follow in 0.9.31, the low ones and the docs in
0.9.32.

### Changed

- **BREAKING:** the rulebook refuses every qube of AI space, outside a hidden
  project's own slot, every service into that project's qubes, dialogs
  included: a copy, a file or URL opened there, an app started there, a
  window's image read. Before, the rulebook refused those dialogs into its
  members only from the hub, and the hub runs commands in all of AI space, so any qube it
  operated could put a copy dialog naming a hidden qube in front of the
  operator. A made-up name
  and `@default` still get the dialog, so the refusal tells a source the hub
  operates no more than the hub's own refused call does (measured on Qubes
  4.3.1's policy engine). A hidden project's lead loses its dialog copy into
  its own dump sink (its members copy there with no dialog), and StartApp and
  GetImageRGBA lose their dialogs inside a hidden project. `qmcp check` checks
  52 claims of the rulebook (51 before).
- Qube locks, the create lock and the new acting locks are taken through a
  turnstile (`<name>.queue` beside each lock; `/run/qmcp/create.queue` is
  declared in tmpfiles, and `qmcp check` fails when the services group cannot
  write it). A service passes through; an operator's command, the restore
  check and the gate wait in it, so calls that arrive after them wait behind
  them. A hub that kept calls going on a qube could hold its lock, or the
  create lock, off the operator's commands until they refused.
- A lead's removal or change, and a project's delete, wait for every call of
  the old lead's to a dom0 service that changes something and is already
  past its check: each such call now holds its caller's acting lock
  (`/run/qmcp/calls/<caller>.acting`) from its check under a lock to its
  reply, and the command takes it exclusively, in its turnstile, so the lead
  cannot hold it off by overlapping its calls. The command runs under the old
  lead's lock and kills again a start of the hub's that lands after. A call
  still running 60 s after the command starts waiting for it can finish after
  the command, which says so. A
  promotion, by `project lead` or `project create --lead-promote`, holds the
  promoted qube's lock from before its plan to the end. The demotion's kill
  is read back.
- The anonymity gate kills at once, as before, then takes the locks of the
  qubes it stops, waiting at most 5 s in all for one run, and kills again any
  that runs once it has them or the 5 s are up, so a start that a call in
  flight makes within those 5 s is killed by the same run rather than the
  next.
- The restore check's hold, when it went on without a qube's lock, waits
  again and reads the hold back. A qube a call already running removed is
  reported and not counted as held or failed; a hold whose call outlasted
  both waits is reported and makes `qmcp gate` exit 3. `qmcp restored reject`
  says when it went on without the lock.

### Fixed

- `qmcp seal`, the expiry pass and the boot seal refused a drop box and the
  hub, and stopped on a failed read that only `qmcp open` needs (its tags,
  whether it provides network), so a hand-written open badge on a drop box
  gave the hub root in it until it was removed by hand. A seal now refuses
  only a missing name and dom0, takes the badges off any other qube, and never
  kills the hub. The expiry pass seals a window on a qube whether it provides
  network cannot be read, and one failing seal no longer ends the pass. The
  window offers Seal on any qube row wearing an open badge.
- A seal whose kill failed exited 0 and was audited as sealed; neither it nor
  a seal cut short after its badges was ever tried again. The window's record now becomes a
  pending kill (the qube's UUID and start time) before the badges come off,
  and goes only once the kill is read back. Every expiry pass and boot seal
  tries it again, under the qube's lock when it is had within 2 s, and drops
  it without a kill once the qube is down, has been started again (when its
  start time reads, at the seal and now) or is another qube of that name;
  `qmcp check` fails on it, `qmcp open` refuses the qube, and `qmcp seal`
  exits 3 while it is pending (a named seal for its own, or 1 when its second
  kill fails; a sweep for any). One recorded on the hub while its file did
  not read is dropped once it reads. The installer's seal step goes
  on past a pending kill once no qube reads as wearing an open badge, and
  says so.
- A re-open whose badge write failed took the old window's badges off without
  a kill. It now seals the old window, kill included, and says so.
- `qmcp check` now also fails when `/run/qmcp/open` is not the services
  group's to write: a pass that cannot rewrite a record cannot keep a pending
  kill.

## [0.9.29] — 2026-10-15

**The audit round's high findings.** The audit of 0.9.28 found authority that
was taken away only on paper: a revoke that asked the qube to stop, hub calls
that landed after the operator's command, a gate that never killed a stopped
qube again, creates that judged their template before a long wait, new qubes
in AI space before their network was set, and paths by which the hub reached a
hidden project's disposable template. This release closes them. The medium and
low findings follow in the next releases.

### Added

- Two suites from the audit: `tests/test_interleave.py` runs 25 pairs of
  operations at once, pausing one at every qubesd call while the other runs
  with real lock waits, and requires a serial outcome; `tests/test_crashpoints.py`
  interrupts 41 state-changing operations at every qubesd call, by a handled
  failure and by a death, and requires that no authority is gained and every
  leftover is named by `qmcp check`. Three known leftovers are marked as
  expected failures until the release that fixes them.

### Changed

- **BREAKING:** `qmcp revoke`, and an accepted `qube-revoke`, kill the qube if
  it runs instead of requesting a shutdown, and read its power state back. A
  guest the hub ran as root can ignore a shutdown request and a paused one
  refuses it; either ran on outside AI space while the command exited 0. A qube still running after the kill fails the command (exit 1),
  with its badges already off. `--no-shutdown` is unchanged. The second tick,
  the window's Revoke form and the tool's description say "killed".
- **BREAKING:** the anonymity gate kills every running qube of a project it
  finds unsound, on every run, whether or not it wears `qmcp-stopped`. Before,
  a qube marked stopped was never killed again, on the premise that only the
  operator could have started it. A start qubesd had accepted reads halted
  until its domain exists, so a run could mark it stopped just before it came
  up; a failed `qmcp-blocked` write, and an autostart left on, broke the
  premise too, and in each case an anonymous project's qube ran on the broken
  path for good. The operator can no longer start one by hand to look at it
  while the project is unsound. The gate also turns `autostart` off on every
  run where it is still on, so a write that failed is tried again.
- **BREAKING:** `qubes_run_disposable` kills its disposable after the command
  instead of requesting a shutdown; after a command that ran, a kill that is
  refused reports stage `kill` (it was `shutdown`).
- One lock per qube, under `/run/qmcp/qubes/` (declared in tmpfiles, checked
  by `qmcp check`). The lifecycle, property and feature services, and a clone
  for its source, take it once the qube resolves, check the caller and the
  qube again under it, and hold it until their reply. `manage`, `guard`,
  `revoke`, `open`, `seal`, `project move`, setting a model qube, and the
  restore check's hold, accept and reject take it too. A command that grants
  authority refuses when the lock stays held past its wait. `guard`, `revoke`
  and `seal` go on without it, then wait for the lock again, when no new call
  can get past its check, and make their effect hold: a revoke or a seal kills
  again what a call in flight started, and a guard reports a remove that won.
  The restore check's hold goes on without it after 2 s, and reject after
  60 s; neither waits again. A hub start racing an
  operator's revoke left the qube running outside AI space with `qmcp check`
  GREEN (reproduced on Qubes 4.3.1); a remove in flight destroyed a qube the
  operator had just guarded, or the restore check had just held.
- `qmcp open` and an accepted `qube-open` warn, in the report and in red in
  the second tick, when a hidden project runs from the template being opened:
  the hub then runs commands as root in what that project's lead and workers
  run.

### Fixed

- A spawn and a disposable judged their template only before waiting up to
  120 s for the create lock. A template stopped by the gate, revoked, held, or
  approved for a hidden project meanwhile was still built on. They judge it
  again under the lock, as a clone already judged its source.
- A new qube wore `ai-managed` (and an anonymous project's badges) while still
  on Qubes' default network and default disposable template; a start in that
  moment booted it there. Spawn, clone, a fresh lead and a dump sink now set
  and read back the network and default disposable template before the qube
  is labelled or badged; a disposable, which the platform creates already
  wearing its template's tags, has both set before qmcp labels and stamps it.
- A named DispVM was budgeted as a fresh 2 GiB private volume, while qubesd
  gives it its disposable template's private size: AI space, or a project,
  could end far over its cap. It is counted at least at the template's size.
- Approving a disposable template for a hidden project left the hub's earlier
  disposables and named DispVMs of it in the hub's reach, each start of which
  hands over the template's home as it is then. Approving one is refused while
  any such qube exists, `qmcp check` fails on one, the hub's clone of a qube
  whose template is hidden answers as a source that does not exist, and a
  create whose new qube arrives wearing `qmcp-hubblind`, `qmcp-blocked` or
  `qmcp-stopped` unasked is rolled back instead of having the badge stripped.
- A project proposal (create, edit, lead, firewall) naming a hidden project's
  disposable template, model qube or a lead's source was accepted, and only
  the project label was checked. It now fails as a proposal naming a qube that
  does not exist, in the command's own words.

## [0.9.28] — 2026-10-12

**The last proposal types.** The hub may now ask the operator to manage a qube
(bring it into AI space, or take a guarded one out of the guarded state), to
revoke one, and to install exact packages into a template in AI space.
`qmcp template install` is the operator's own command for the last of those.
Each always needs the second tick, and nothing changes until the operator
accepts.

### Added

- Proposal type `qube-manage`: the options of `qmcp manage QUBE`. Accepting
  refuses a qube that holds a PCI device, or whose devices cannot be read (the
  hub would have root over a USB or network controller); the operator's own
  `qmcp manage` still takes one. The second
  tick names what accepting would do to that qube as the fleet is now, if
  the command takes it: that it
  comes into AI space or out of the guarded state, that it is a template and
  which projects approve it, the qubes built on it (the hub and enrolled
  gateways named), that a disposable template's disposables would join AI
  space managed (and, for one adopted into AI space, that the rulebook then
  refuses every qube a disposable from it), the projects whose model qube it
  is, any anonymous project the anonymity gate would then stop, and that an
  open qube's window ends.
- Proposal type `qube-revoke`: the options of `qmcp revoke QUBE
  [--no-shutdown]` (`shutdown`, true unless given false, always stored). The
  second tick names the slot it leaves, the projects that lose it as their
  model qube or as an approved template, and whether it is shut down. The
  command still refuses a lead, and accepting refuses a qube outside AI space:
  `qmcp revoke` would still pin its default disposable template and shut it
  down, which is the operator's to ask for, not the hub's, which cannot see it;
  and it refuses `shutdown` false for a qube the hub could run commands in
  (managed, or open), whose processes would run on outside AI space. The
  second tick also names an open window it ends, that Qubes refuses to shut
  down a gateway with a qube running on it, and a disposable that Qubes
  removes when it stops.
- Proposal type `template-install`: a TemplateVM in AI space and 1 to 32
  exact package names, the options of `qmcp template install`. The second
  tick names the packages and the projects that approve the template, and
  says that their dependencies come too, that every qube built on it runs them
  from its first start after the template has shut down, that on Arch the
  install upgrades the template, and that the install scripts of each package
  and dependency run as root and can add a repository or download more.
- `qmcp template install TEMPLATE PACKAGE...` (root): exact packages, and
  what they depend on (never recommended or weak dependencies; an install that
  would remove an installed package is refused, though one may be upgraded
  when a new one needs it, and on Arch `-Su` may replace a package as the
  repositories say), into a TemplateVM in AI space, guarded or managed,
  with its own package manager,
  from the repositories it already trusts, over its update proxy. A halted
  template is started for it and shut down again. dom0 finds the package
  manager by a probe's exit status (apt-get, dnf or pacman) and runs one fixed
  script as root. A name is letters, digits, `.`, `_`, `+` and `-`, a letter or
  digit first, never a `-` last; then, inside the template and before anything
  is installed, each name must be a package's exact name in its repositories,
  or the whole install is refused. Measured on Qubes 4.3.1's templates: apt
  reads a name it does not know that holds a `.` as a regular expression and a
  trailing `-` as a removal, and dnf a name with a version as that version, a
  downgrade included. apt-get runs non-interactive and keeps a changed
  configuration file, as Qubes' own updater runs it, with
  `--no-install-recommends` and `--no-remove` (with `-y` alone it removes a
  package that conflicts: measured, `chrony` removes `systemd-timesyncd`); dnf
  refreshes its metadata first, so a name is never refused for lists it
  could not fetch, takes no weak dependencies, ignores obsoletes, removes
  nothing (it never does without `--allowerasing`) and takes no `--`, which
  dnf5 refuses; on Arch it runs `pacman -Sy`, the check, then `pacman --needed
  -Su` with the names, so the install upgrades the template, never a partial
  upgrade (517 s on an Arch template two months behind). dom0 decides on the
  exit status alone. The last 40 lines the package manager wrote follow,
  escaped, ending after a successful install with each package's installed
  version (on Debian, Qubes' own hook lists every pending upgrade after each
  run, which filled the whole 20-line tail of an earlier build on the dev
  box); dom0 reads the output in bounded
  chunks and keeps 64 KiB of it. It
  waits up to 30 minutes; one that does not finish is a failed step, saying
  whether dom0 shut the template down (stopping the install part-way), its
  shutdown did not complete, or, in a template that was already running, the
  install may still be running or may have stopped part-way. A started
  template whose shutdown does not complete fails the report too, and an
  install stopped before its script ran (the probe, say) says what became of
  a template it started. It
  refuses another class, a template outside AI space, one the anonymity gate
  stopped, one held for review and a hidden project's. One operator audit line per run, with the template and the
  package names.
- MCP tools `qubes_propose_manage`, `qubes_propose_revoke` and
  `qubes_propose_packages`.
- The window: Install packages on a template row in AI space, a form that
  shows the command as the names are typed and refuses a bad name before OK;
  the proposal pane names each new option.
- A qube of a hidden project named by `qube-manage`, `qube-revoke` or
  `template-install` fails at accept with the command's own words for a name
  that does not exist; its second tick holds only what the proposal itself
  says. A qube that cannot be looked up, or whose badges cannot be read, at
  accept refuses. `show`'s plan names a refusal the command will make that it
  can see first (a lookup that failed, dom0, the hub or an unreadable hub
  file, a drop box, a held qube, for a manage a qube holding a PCI device and
  a gateway, for a revoke a lead, a qube outside AI space and `shutdown` false
  for a qube the hub could run commands in, a template the install refuses);
  the rest only the command finds at accept.
- An accepted `template-install` lets the project commands' locks go once the
  proposal is marked, before the install runs: those include the create lock,
  which every create of the hub and the leads waits on, and an install can take
  many minutes. Every other type holds them through its command.
- `tests/redteam_suite.py` submits package expressions (a removal, a glob, a
  version, a group, an option) and checks each is refused at submit.

### Changed

- The window's proposal list heads its subject column "Subject" (it read
  "Project", though `qube-open` already named a qube there).
- One `qmcp template prepare` or `install` at a time in a qube: a second
  refuses at once, since either may shut down a qube it started, which would
  stop the other's write part-way. Its lock is never opened through a link.
- `qmcp manage` of an open qube ends its window, with no kill (a badge left on
  it had the expiry pass kill a qube that was now managed); `qmcp revoke`
  clears an open qube's window record with its badges.
- `qmcp manage`, `guard`, `revoke` and `open` refuse every name while
  `/etc/qmcp/hub` cannot be read: with the file unread, any name may be the
  hub. `qmcp seal`, the expiry pass and the boot seal still take a window off
  then, and only skip the kill.
- An accept interrupted (Ctrl-C) while its command runs records the
  proposal as failed, with an audit line, before the interrupt goes on.
- A proposal is the options of one `qmcp` command (it was "one `qmcp project`
  command", which `qube-open` already was not).
- README, "Updating": the commands that update the hub's copy, with git or
  from the release tarball, and each lead's.

### Fixed

- `qmcp manage`, `guard` and `revoke` did not refuse dom0 (source-read, not
  run on dom0): `manage dom0` and `guard dom0` would label dom0 and put
  `ai-managed` (and `qmcp-guarded`) on it, and `manage` and `revoke` would set
  its default disposable template to none, `revoke` before its shutdown
  failed. Every role action now refuses dom0 before it writes anything.
- README step 1 sent a hub without git to "the way step 4 does for a lead";
  the copy from dom0 into a lead is in step 5.

## [0.9.27] — 2026-10-10

**Linux standalones.** A project's worker or lead, and one of the hub's own
qubes, may be a StandaloneVM: its own copy of a template's root, so the tools
installed in it stay across restarts. A clone now lands where its source is.
And every copy dom0 makes is built in its own order, so a new copy is in AI
space only from the moment dom0 stamps it (a named disposable's clone excepted,
below).

### Added

- `qmcp.SpawnAIManagedQube` takes `klass: StandaloneVM`, for the hub and for a
  lead: a StandaloneVM from a TemplateVM (a lead's from its approved
  templates), under an AppVM's create checks (name space, birth network, cap,
  quota, create lock). It takes the template's features, as Qubes' own
  `qvm-create --standalone` does; the template's own values of the properties
  an AppVM follows from its template (memory, vCPUs, kernel, kernel options,
  virt mode and the like; not its boot mode, which an AppVM takes from the
  template's `appvm_default_bootmode`); and a copy of its root, as the template
  was when it last shut down (measured on Qubes 4.3.1), in the template root's
  pool. Its private volume is new. It takes none of the template's tags but
  `anon-vm`, no firewall rules and no device assignments. An AppVM built on a
  Whonix template also gets what Whonix's own addon puts on it
  (`sdwdate-gui-client`, measured for a lead); a standalone does not.
  Its root counts against the pool cap and a lead's quota at the template
  root's full size. The hub's standalone joins p00 and a lead's its project.
- A standalone's copy of the in-qube services comes with its root. Its
  `qmcp-services` label is the template's when the template read as halted,
  with that same label, just before and just after the copy; otherwise the
  template may have been refreshed since it started, so the label reads
  `unknown: copied from a running qube`, which
  `qmcp check` reports as behind and the refresh brings up to date the next
  time the standalone runs. A template never prepared gives a copy with no
  label. The same holds for a clone of a template or a standalone.
- **Standalone leads.** `qmcp project create` and `qmcp project lead` take
  `--lead-class standalone` with `--lead-template`; the `project-create` and
  `project-lead` proposals take `lead_class`, stored only when it is
  `standalone`, so a proposal stored before 0.9.27 reads back with the same
  fingerprint; the window's New project and Change lead forms have the tick,
  and its proposal pane shows the field. A cloned or promoted lead keeps its
  source's class, and its source may now be one of the hub's StandaloneVMs as
  well as one of its AppVMs. A lead made from a template or a clone carries the
  `anon-vm` of the qube it is made from, which a template-based AppVM lead
  otherwise had only from Whonix's own addon and a standalone would not have.
- `qmcp project move` takes a managed StandaloneVM, into p00 or a project:
  moving a standalone the operator built into a project is the operator's
  approval of what it runs, as approving a template is. `qmcp check` warns
  about a managed standalone in no slot, as about an AppVM.
- The hub's `qubes_spawn` offers `StandaloneVM`; `qubes_propose_project` and
  `qubes_propose_lead` take `lead_class`.
- Standalone sections in `tests/seat_suite.py` and `tests/lead_seat.py`: a
  standalone spawned, run as root, a write to its root kept across a restart,
  and its clone (from the lead, refused by the quota). `lead_seat.py` now asks
  for a quota with room for one standalone worker.

### Changed

- **BREAKING: a clone lands where its source is, for the hub and a lead
  alike.** A clone of a p00 qube joins p00 and a clone of a project's member
  joins that project: for the hub it is then named inside the project's names
  (`ai-osint-…`, not `ai-hub-…`) and counts against its quota. A clone of a
  lead, of a template or of a qube in no slot joins no slot; 0.9.26 put the
  hub's clone of an AppVM in no slot in p00. Taking a project's qube into p00
  stays the operator's move (`qmcp project move`): p00's qubes copy files
  among themselves without a dialog.
- **Every copy dom0 makes is built in dom0's own order:** the hub's and a
  lead's clones, a standalone, and a lead cloned from one of the hub's qubes.
  dom0 creates the qube with none of the source's tags, copies properties,
  features, notes, the operator's tags and restrictions, firewall rules and
  the volumes the source keeps (each in its source's pool) into it, and only
  then labels and stamps it, restricting badges first. A named disposable's
  clone is the one exception: qubesd gives it its disposable template's tags
  in the create call itself. qubesadmin's `clone_vm`, used before, also copied
  device assignments and menu entries; a clone no longer gets those. Nor does a
  clone of a disposable template get its `preload-dispvm-max`, which would
  start preloading disposables from the copy before it is finished; the
  operator sets it.
- A clone checks the template it is built on: not one the anonymity gate
  stopped, not one the restore check holds or would hold, and for a lead one
  on its project's approved list. The hub's clone
  into a project stays on that project's worker networks.

### Fixed

- A clone could be in AI space before its restricting badges. qubesadmin's
  `clone_vm` copies the source's tags one by one, in the sorted order qubesd
  lists them (read from both projects' source), so `ai-managed` landed before
  `qmcp-anon` and `qmcp-hubblind`: a lead's clone of a member of a hidden
  anonymous project wore `ai-managed` without `qmcp-hubblind` for a moment,
  when the hub's list could show it, and the hub's clone in anonymous mode
  lacked `qmcp-anon` for that moment. Reproduced against a test fake that
  copies tags in that order; the hub seeing such a clone was not measured on
  hardware. Every copy is now built in dom0's own order (above).
- A create could copy a qube that came back from a backup, or was copied by
  hand, in the seconds before the gate's pass held it, and the copy, labelled
  with its own UUID, was never held. Every create now refuses to copy or build
  on a qube in AI space whose `qmcp-id` label is not its own, under the create
  lock, which the gate's pass takes too; so do `qmcp project create` and `lead`
  for a lead's source or template.
- A clone checked its source only before waiting for the create lock: a source
  the gate stopped, the restore check held or a move took into another slot
  during that wait was still copied. The source, the template it is built on
  and the project it lands in are now read again under the lock.

## [0.9.26] — 2026-10-10

**The operator's tools, first of 1.0's releases.** qmcp's in-qube services are
kept in dom0 so a template can be prepared at any time; a qube that comes back
from a backup, or is copied by hand, waits for the operator's review instead of
rejoining whatever project holds its slot now; the operator files can be
exported into a file a Qubes backup carries, and imported onto a fresh install;
and the caps and birth egress can be changed with a command.

### Added

- `qmcp template prepare QUBE` writes the two in-qube services into a
  TemplateVM or a StandaloneVM as root, starting it if it is halted and shutting
  it down again afterwards, and labels it with their version (the feature
  `qmcp-services`). The installer keeps the services in
  `/usr/local/lib/qmcp/template-rpc/`, so this works after a dom0 reboot, when
  the release unpacked under `/tmp` is gone.
- `qmcp-refresh.timer`: every minute, as the gate's dom0 user, `qmcp template
  refresh` writes the installed services into every RUNNING prepared template
  or standalone that carries an older version, with one audit line (caller
  `refresh`) per qube it wrote into. It never starts a qube: a halted one is
  brought up to date the next time it runs, and the qubes built on a template
  get the new services once it has shut down and they restart. It skips a qube
  the anonymity gate stopped or the restore check holds. A unit of its own, so
  a qube that stalls the write cannot delay the gate.
- An "in-qube services" item in `qmcp check`: amber for a template a project
  approves, a managed qube's template or a managed standalone whose label is
  missing or not the installed version. It reads dom0's record, not the qube's
  disk.
- **The restore check.** dom0 labels every qube it brings into AI space, and
  every qube before a project command badges it, with the feature `qmcp-id`, set
  to the qube's own UUID. A Qubes restore and `qvm-clone` give a qube a new UUID
  and keep its tags and its features (measured on Qubes 4.3.1, for `qvm-clone`,
  a restore beside the original and a restore with the original gone), so a
  restored or
  hand-copied qube's label no longer matches; one with no label at all counts
  the same. The gate's next pass, normally within about 15 seconds, puts
  `qmcp-quarantine` on it: three lines in the rulebook's first section refuse
  every qrexec call into it and out of it; the services refuse to operate it,
  create from it or take it as a principal. Until it is reviewed the
  operator's commands refuse to manage, guard, revoke, open, move or prepare
  it, to take it as a template (a cloned or promoted lead's included), a
  lead's source, a model qube, a project's or lead's network or birth egress,
  to change, remove or set the firewall or model of a held lead, and to
  migrate it. Every operator command that gives a badge refuses a qube that
  wears one with no label or another's, held yet or not, but `migrate` on a
  fleet where no qube in scope carries a label yet (v0.9.16's). These still
  act on it: `seal`, `gateway remove`, taking a model qube away, `project
  unblock` (the hold stays), `import`, which brings back records that may name
  it, `project delete`, which removes a held lead or member and strips the
  slot's badges from every qube that wears them, and dom0's own passes, which
  may still put a badge that only restricts on it (the anonymity gate's stop,
  the installer's `qmcp-anon`). A disposable that
  Qubes makes itself and cleans up, from a labelled disposable template,
  carries the template's label and is not held. It keeps the
  badges it came back with.
- `qmcp restored list [--json]`: each such qube, what its badges make it, and
  whether that agrees with the project records now (`null` when the records do
  not read). `qmcp restored accept QUBE...` labels the qubes named and lifts
  their hold; `--all` takes every qube held when it runs. The window's Accept
  all, on the Check tab, names the qubes it showed. `qmcp restored reject QUBE`
  takes every qmcp badge off it, the routed ones first and the hold last, then
  its label. `qmcp manage` and `guard` label a qube with no qmcp badge afresh,
  and refuse a badged one whose label is missing or another qube's; `revoke`
  refuses a held qube, which is rejected instead.
- A "restored qubes" item in `qmcp check`: amber for each qube held for
  review, red for a badged qube whose label is missing or not its own and that
  is not yet held.
- `qmcp export [FILE]` writes the operator files (`/etc/qmcp`) into one file,
  by default `qmcp-export-<time>.json` in your dom0 home, mode 0600, never over
  an existing file. A Qubes backup takes dom0 in as its user's home and nothing
  else (measured), so a backup with dom0 ticked now carries them. Not in it: the
  proposals and the audit chain.
- `qmcp import FILE` puts an export back onto a fresh install: refused while any
  project, gateway or p00 sink is recorded, or for an export of another hub, or
  for an ordinary export onto an install in anonymous mode. An export of an
  install in anonymous mode goes onto a normal install, and `install.sh
  --anonymous` turns the mode on once the qubes are restored and accepted. A
  backup does not carry dom0's update routing: with anonymous projects, send
  templates' updates through the anonymiser again before the import.
- `qmcp settings set [--pool-cap SIZE] [--private-cap SIZE] [--birth-egress
  QUBE|none]`. A pool cap below what AI space already holds is refused; birth
  egress must be an enrolled gateway that is not held. It cannot change the
  hub, the mode or the name prefix.
- The window: Prepare on a template or standalone row and on the Check tab,
  Edit settings, Export and Import on the Settings tab, held qubes under Needs
  attention with Accept and Reject, and Accept all on the Check tab.
- A README section on updating, and one on backing up and restoring.
- Four more claims in the policy's precedence check (51), for the quarantine
  lines.

### Changed

- **Upgrading from any release before 0.9.26, or reinstalling over the operator
  files a plain `uninstall.sh` of one kept when no qube carries a label or a
  hold yet,
  labels AI space once.** v0.9.16 wrote no version file; the installer knows it
  by the files it installed. `qmcp migrate` writes no label; it refuses a qube
  held for review and, once any qube in scope carries a label, one in scope
  whose label is missing or another's. The installer
  labels every qube already wearing `ai-managed`, `ai-dump` or a `qmcp-` badge
  that has no label and is not held, while the gate's timer is stopped. A
  fresh install seeds
  none (with `--anonymous` it labels the hub as it gets `qmcp-anon`): a badged
  qube with no label of its own there came back from a backup or a copy, or was
  badged by a release before 0.9.26 and kept through `uninstall.sh --purge`, and
  the gate holds it. After upgrading, prepare once each template `qmcp check`
  names under "in-qube services": dom0 keeps no record of what an earlier copy
  loop wrote into it. Rolling back to 0.9.25 needs every held qube accepted or
  rejected first, then this release's `uninstall.sh` before 0.9.25's
  installer.
- `qmcp gate` holds restored qubes before it judges the anonymous projects; it
  prints what it held on standard error, so `qmcp gate --json` is unchanged.
  It also exits 3 when that pass could not run, or a hold or a read failed.
- The services' check of the hub reads its tags once, for both
  `qmcp-blocked` and `qmcp-quarantine`.

### Fixed

- The public design document said 40 policy claims in two places; 0.9.25
  checked 47.

## [0.9.25] — 2026-10-09

**Sealed qubes (M5): the operator's open window.** A guarded qube is a
refusal, not a state the hub can change, and until now the only way to let the
hub into one was `qmcp manage`, which lasts until the operator remembers to
guard it again. A window is the bounded form: one qube, one stretch of time,
and nothing wider than the work needs.

### Added

- `qmcp open QUBE --for DURATION [--firewall]`. The hub may then run commands
  in that guarded qube as root and copy a file in, which Qubes asks the
  operator to confirm one file at a time; with `--firewall`, write that qube's
  firewall rules as well, under a second badge. It can never change which
  network the qube is on. `DURATION` is `90s`, `30m` or `2h`, at most 24h.
  There is no indefinite window: that is `qmcp manage`.
- `qmcp seal QUBE` closes a window at once and kills the qube if it runs, so
  nothing the hub started in it runs on. A package manager stopped part-way
  may leave the qube needing repair; its files stay.
- `qmcp-seal.service` seals every open qube at boot, ordered after qubesd and
  before any user session, with a drop-in on Qubes' own `qubes-vm@.service` so
  no autostart qube starts before it. A tag survives a reboot and the window
  records under `/run/qmcp/open/` do not, so nothing is left trusting a record
  that is gone.
- `qmcp seal --expired`, which the anonymity gate's timer runs every 15
  seconds: it seals a window that has run out, one whose record does not read,
  and one on a qube `qmcp open` refuses.
- An "open windows" item in `qmcp check`: amber while a window is healthy, red
  for a badge with no record, an expired one, the firewall half on its own, or
  either badge on a qube that may not be opened.
- The window and Seal in the operator's window, with what is left of a window
  in the details pane, and the check light amber and saying so while any
  guarded qube is open.
- A `qube-open` proposal, so the hub can ask for a window. It always needs the
  operator's second tick, and the reasons name the qube, how long, the
  firewall half when it is asked for, and that sealing kills the qube. The hub
  can never open a window itself: the rulebook refuses it every dom0 service
  its own lines do not name, `admin.vm.tag.Set` included.
- Seven more claims in the policy's precedence check (47), covering the
  window's own lines and the firewall write into a guarded qube.

### Fixed

- `qmcp gateway enroll` took a hub file it could not read as "there is no hub",
  so a hub qube that provides network could be enrolled as a gateway while
  `/etc/qmcp/hub` was unreadable. It now refuses until that file reads, as the
  model-qube check beside it always did.
- The server reported its version as `0.0.0+unknown` on every documented
  install, since none of them installs the package: it now falls back to the
  `pyproject.toml` of the tree it was imported from.

### Changed

- The README's step 1 says that `git` is not in every template — measured on
  Qubes 4.3.1, the Debian 13 xfce template ships it, the Fedora 43 xfce and
  Arch templates do not — and what to do instead. The in-qube services were
  measured on all three: a lead and its workers run on each.

## [0.9.24] — 2026-10-09

**Networks, part four (M3d): anonymous mode.** `install.sh --anonymous` makes
an installation in which every project is anonymous and the anonymity gate
judges the hub too: the hub qube and every qube in AI space that is not an
anonymous project's lead, member or model qube, guarded routers aside: its
qubes in p00, the templates, disposable templates and disposables it made, and
anything else in AI space. Each of them wears `qmcp-anon`, so the rulebook
refuses it any `qubes.OpenURL` or `qubes.OpenInVM` into another qube, dialog or
not. Each that is not a TemplateVM sits on an anonymising gateway or on none;
a TemplateVM has no network, and every TemplateVM their systems come from sends
its updates only to an upstream you ticked for updates, or nowhere. A
violation by the hub or one of its p00 qubes stops the hub and p00; a
violation by any other of them stops that qube alone: the block refuses the
hub every use of it, a call into it, a start, a clone and a create from it.
qmcp cannot check whose account the hub's model uses, nor what the hub qube
did before the mode: use a hub qube and a model account that never ran on
clearnet. No qmcp command turns the mode off; `uninstall.sh --purge` does.
Also in this release: you now say which anonymising gateways' upstreams carry
template updates anonymously, a stopped qube is refused as a caller as well as a
target, and a qube may move into or out of an anonymous project behind a
warning.

### Added

- **`install.sh --anonymous`.** Refused, before anything changes, while an
  ordinary project exists or a gateway that is not anonymising is enrolled, and
  unless the gate finds the hub sound. It lists every qube already in AI space
  that the hub's check will cover ("a qube has a past": what it holds and what
  it was used for come with it). After the policy, it puts `qmcp-anon` on the
  hub and on each of them, writes `/etc/qmcp/mode`, and puts it on once more,
  for a qube the hub made meanwhile. An update keeps the mode without the
  option; an install over a mode file that does not read is refused.
- **The hub's check, in anonymous mode** (`dom0/qmcp/anon.py`). Its subjects:
  the hub, and every qube in AI space or wearing p00's badge that is not an
  anonymous project's lead, member or model qube, but a guarded router (an
  enrolled gateway, or another qube that provides network, wearing
  `qmcp-guarded`), which nothing in AI space operates. An unguarded one is
  judged: the rulebook cannot see `provides_network`, so the hub may run
  commands in it. Each
  wears `qmcp-anon`; each that is not a TemplateVM is on an enrolled
  anonymising gateway still on its recorded network, or on none, and dom0's
  policy gives it no `qubes.UpdatesProxy`; each TemplateVM it judges or that a
  subject's system comes from has no network of its own and sends its updates
  only to a ticked upstream (below), and a disposable template a subject comes
  from is on an anonymising gateway still on its recorded network, or on
  none. A template the hub manages may
  stay managed. A violation by the hub or a p00 qube blocks and kills the hub,
  every p00 qube and every other offender; one by any other subject, that qube
  alone. A mode file
  that does not read blocks the hub and p00 without a kill, as a read that
  fails twice does. The verdict carries `hub` and `offenders`; the timer runs
  it every 15 seconds, also when there is no anonymous project.
- **`qmcp project unblock p00`** (or `hub`) clears the hub's stop once a fresh
  run finds the hub sound; autostart stays off. In normal mode it takes off
  whatever `qmcp-blocked` and `qmcp-stopped` a mode left.
- **In anonymous mode**: the hub's spawns, clones and disposables wear
  `qmcp-anon`, and a disposable template passes it to its disposables; `qmcp
  manage` and `qmcp guard` put it on a qube joining AI space (not a gateway)
  before `ai-managed`, and a qube made a project's model qube wears it too, so
  it is still sound under the hub's check once its project goes (the
  installer stamps an anonymous project's model qube as well); the hub's create onto
  a gateway that is not anonymising is refused; `qmcp project create` makes an
  anonymous project without `--anonymous` and refuses a label; the hub's
  proposal for an ordinary project is refused when it is submitted; `qmcp
  gateway enroll` refuses a clearnet gateway and `gateway set --anonymising no`
  is refused. A service whose call depends on the mode and cannot read the
  mode file refuses, and makes nothing.
- **The updates tick.** `qmcp gateway enroll NAME --anonymising --updates`,
  `qmcp gateway set NAME --updates yes|no`, and `updates` in
  `gateways.json`: your word that the qube above an anonymising gateway
  carries templates' updates anonymously. Only a ticked upstream counts for a
  template's updates. That closes 0.9.23's known gap: a VPN qube enrolled with
  no router in front has `sys-firewall` above it, which dom0 cannot tell from
  `sys-whonix` above a router. Marking a gateway again keeps the tick only when
  the recorded network is the same. Taking the tick off is refused where the
  gate would then stop a project or the hub. `qmcp gateway list` shows it.
- **`install.sh --updates-via GATEWAY`** (repeatable) ticks an enrolled
  anonymising gateway as part of the install, before the gate's timer runs the
  new code.
- **`qmcp check`** fails while the mode file does not read, and in anonymous
  mode on an ordinary project or a clearnet gateway; the hub may wear
  `qmcp-anon`, `qmcp-blocked` and `qmcp-stopped` in the mode, and the gate's
  heartbeat is required while the mode is on. `qmcp settings` shows `mode`.
- **The window.** Settings shows the mode. The Anonymity tab shows the hub's
  verdict with the qubes in violation, and Unblock runs `qmcp project unblock
  p00`. In anonymous mode *New project*'s Anonymous tick is on and stays on,
  and the gateway forms refuse a clearnet gateway. *Enroll* and *Change
  gateway* have the updates tick. Move offers the anonymous projects, marked,
  and shows the command's warning in red.
- **`tests/test_mode.py`**: the mode file, the tick, the hub's check and what
  each violation stops, creates and proposals in the mode, and moves.

### Changed

- **BREAKING, for anonymous projects: a template's updates count only through
  a ticked gateway.** A gateway entry from 0.9.23 is unticked, so an anonymous
  project whose templates update through its upstream would be stopped by the
  first run of this release. `install.sh` names each such project and changes
  nothing; run it again with `--updates-via GATEWAY` for each gateway whose
  upstream is the anonymiser itself (`sys-whonix`, a VPN qube), never
  `sys-firewall`.
- **A `qmcp-blocked` qube is refused as a caller too**: two lines at the top of
  the rulebook, to `@adminvm` and to `@anyvm` (which does not match `@adminvm`).
  A stopped lead or worker that you start by hand to look at reaches nothing,
  by any service, dom0 and its own model qube included; before, only the
  services refused a stopped lead. In anonymous mode this is what keeps a
  stopped hub out of AI space. The gate asks where a stopped qube's updates
  would go once it is cleared, since the rulebook now denies it its updates
  too. Two more claims are checked for precedence (40 in all).
- **A qube may move into, out of or between anonymous projects** (0.9.23
  refused it). The move needs `--yes` and says first that the qube has a past
  and may link the projects it has been in, and, out of a hidden project, that
  it hands the hub the qube's contents. The gate judges the project the qube
  goes into, and in anonymous mode the hub, as the move would leave them: the
  move is refused if the project would be unsound, or if the hub's check would
  stop more qubes or the moved qube itself; a qube the gate stopped does not
  move. A qube moved in wears the project's anonymous badges, which
  go on before its slot badge; the hidden badge comes off last.
- **The installer stops `qmcp-gate.timer`** while it changes things, after a
  run already going has finished, so the timer starts no run while files are
  replaced (a `qmcp` command you run meanwhile still runs the gate), and
  starts it again at the end, then runs the gate once, so the heartbeat is
  this release's. An install that fails part-way starts the timer again over what
  it left, so the anonymous projects stay judged; `qmcp check` says what is
  missing. An update in anonymous mode puts `qmcp-anon` back on every qube
  under the hub's check that lacks it.
- **Nothing is made from a qube the gate stopped**: the services refuse a
  stopped template or disposable template as the base of a spawn or a
  disposable (`stopped by the anonymity gate`), as they already refused to
  clone or start one. In anonymous mode the hub's create is also refused on a
  router that is no longer on the network recorded for it, which the gate is
  about to stop.
- **The services refuse a stopped hub**, as they refuse a stopped lead: they
  read the hub's own `qmcp-blocked` on every call, and again under the create
  lock, besides the rulebook's line. The read is the same whatever qube the
  call names, so it tells nothing about names.
- **`qmcp gateway remove`** of a gateway ticked for updates is refused where
  the gate would then stop a project or the hub, as taking the tick off is.
- `gateways.json` entries may carry `updates`. 0.9.23 refuses a registry in
  which an entry carries it: to roll back, take the tick off every gateway
  (refused where the gate would then stop a project, or the hub, that is
  sound now: send their templates' updates elsewhere, or delete the project,
  first), then run this release's `uninstall.sh` (it keeps `/etc/qmcp`)
  before 0.9.23's installer. An installation in anonymous mode rolls back only
  through `uninstall.sh --purge`.

## [0.9.23] — 2026-10-08

**Networks, part three: anonymous projects.** A project can be made
**anonymous**: its lead and workers sit only on anonymising gateways (a Tor or
VPN router you enrolled as such), its templates update only through the qube
directly above one, its lead is made fresh from a guarded template, and a
**gate** in dom0 checks all of it every 15 seconds and after every `qmcp`
command that changes qubes, projects or gateways. Within about 15 seconds of a
condition breaking (at
once when a `qmcp` command broke it), the gate stops the project: it badges its lead and workers `qmcp-blocked` (the rulebook then
refuses every call into them, so qrexec cannot wake them), kills them, turns
their autostart off, writes an audit line and tells you: a desktop
notification from the timer's run, or a line on the command's output when the
command's own run stopped it; only you clear it, once the gate finds the project sound again. An
anonymous project is **hidden from the hub** by default: the hub cannot see,
reach or name any of its qubes, and dom0 gives it a random label, so a name an
agent leaks links to nothing. One the hub may see is hidden from the network
only. An installation-wide anonymous mode, in which the hub itself is checked
too, is the next release.

### Added

- **`qmcp project create --anonymous [--hub-sees] [--note TEXT]`.** No label is
  given: dom0 picks a random one (eight letters and digits), and names the lead
  `ai-<label>-lead`. The lead comes only from `--lead-template`, a TemplateVM
  outside AI space or guarded, never a clone or a promoted qube with a past;
  its network and every worker network are enrolled anonymising gateways (or
  none) that still sit on the network recorded for them; every approved
  template is guarded. A hidden project's lead and workers wear
  `qmcp-hubblind` from birth, before `ai-managed`, as do its dump sink and
  (once guarded, before its model badge) its model qube; every lead and worker
  of an anonymous project wears `qmcp-anon`. The note is yours: kept in dom0,
  shown by `qmcp project list` and the window, never in the lead's view or
  the hub's. The command warns that a template or model qube the hub operated
  before it was guarded can harm a hidden project (guarding removes nothing the
  hub left), and when a hidden project shares an anonymising router with
  another project or the hub (they share its exit, so a destination can tie
  them together).
- **The anonymity gate** (`dom0/qmcp/anon.py`, `qmcp gate [--json]`). For each
  anonymous project: (1) its listed networks and its lead's are anonymising
  gateways still on their recorded network, and every member is on a listed
  network, or on none; (2) a self-hosted model qube has no network, serves
  this project alone, is guarded, and dom0's policy denies it
  `qubes.UpdatesProxy`; (3) every template its
  qubes come from is guarded or outside AI space, a TemplateVM has no network
  of its own and dom0's policy sends its updates to the recorded upstream of an
  enrolled anonymising gateway (`sys-whonix` above a Tor router; never a qube
  further up the chain, never a dialog), and a disposable template's network is
  one of the project's, and a hidden project's wears `qmcp-hubblind`; (4)
  every qube wearing its member or lead badge is in AI space and wears its
  badges, and a hidden project's model qube wears `qmcp-hubblind`. Condition (1) also requires dom0's policy to give no lead or member
  `qubes.UpdatesProxy`, an HTTP proxy around its router. The update
  question is asked with qrexec's own policy parser and qubesd's system
  information, as the policy daemon asks it. On a violation it acts in passes:
  every lead and member badged `qmcp-blocked`, the lead first, then each one
  not yet stopped killed unless it reads halted and badged `qmcp-stopped` once
  it is known to be down (an unreadable power state is no halt), then
  autostart off; a run that changes
  nothing and repeats no failed step writes no audit line and no notification. A read the gate cannot
  make (the gateway registry included) is tried once more; a second failure
  blocks the project without killing it, and a later confirmed violation still
  kills it. A qube whose tags cannot be read makes the run unable to judge,
  since it may be a member. A qube already stopped is not killed again, so you
  can start one by hand to look at it. The gate removes nothing: every qube
  and its data stay. Known gap: an anonymising qube enrolled with no router in front (a VPN
  qube itself) has a clearnet qube above it, which the update condition would
  accept; put a plain router in front, as for Tor.
- **`qmcp-gate.timer`**: the gate every 15 seconds, and 10 seconds after boot,
  as a dom0 user in `qubes`, normally the one the services run as
  (`install.sh --gate-user NAME`, else the user who ran it with sudo, else the
  `qubes` group's only member). Never root: a root process cannot reach your desktop's bus. A run
  that hangs is stopped after 60 s; each completed one touches
  `/run/qmcp/gate.last`, and `qmcp check` fails while an anonymous project
  exists and that is older than 60 s. A run that cannot have the gate's lock
  judges nothing, and `qmcp gate` exits 3.
- **`qmcp project unblock NAME`** clears the gate's stop once a fresh run finds
  the project sound. Autostart stays off; turn it on per qube.
- **The gateway registry records an anonymising gateway's network**
  (`upstream`) when you enroll it or mark it anonymising (`qmcp gateway set
  NAME --anonymising yes`, which also records a new one after you move it). A
  gateway with no network of its own cannot be marked anonymising, and
  unmarking one an anonymous project uses is refused. `qmcp gateway list`
  shows it.
- **The rulebook's section A** opens with denies above every allow: anything
  into a `qmcp-blocked` qube, and the hub into a `qmcp-hubblind` one, by any
  service; and an anonymous qube's `qubes.OpenURL` and `qubes.OpenInVM` to any
  qube, dialog or not, since that qube's traffic leaves outside its router.
  Six more claims are checked for precedence (38 in all).
- **Proposals.** The hub may propose an anonymous project
  (`qubes_propose_project` with `anonymous`, and `hub_sees` for a visible one):
  no label and no lead name, a lead from a template, always the second tick.
  The hub is never told what was created, and a proposal that names a hidden
  project fails at accept as one naming a project that does not exist.
- **The hub's view.** Its lists, reads, events and project rows leave hidden
  projects out, and its lookups read a qube's tags in one call, so a hidden
  qube costs what a missing name costs. A hidden project's approved disposable
  templates are hidden too, when they are approved, since Qubes gives a
  disposable its template's tags: its disposables are never in the hub's view. Project rows add `anonymous`. A lead's
  pool stats add `anonymous` and `hub_sees`.
- **`qmcp check`** runs the gate (and acts on what it finds), fails while the
  timer is not running and an anonymous project exists, warns on a stopped
  project that is sound again, on a hidden project sharing a router, and on
  `qmcp-anon` or `qmcp-blocked` where no anonymous project puts them.
  `qmcp project list` shows a project's kind, note and whether it is blocked.

- **The window.** An Anonymity tab with each anonymous project's verdict and
  failing conditions, and Unblock; *New project* with Anonymous, "the hub may
  see it" and a private note, and the red warnings; tree marks for anonymous,
  hidden, blocked and stopped qubes; the recorded network on the Gateways tab;
  every refresh runs `qmcp gate --json` first. `tests/GUI-CHECKLIST.md` steps
  38-46.
- **`tests/test_anon.py`**, and hub-blind probes in `tests/redteam_suite.py`
  (`--hidden QUBE --visible QUBE`), including the time a hidden name takes to
  answer, measured as the hub sees it.

### Changed

- **A qube the gate stopped is untouchable through the services**: no dom0
  service starts, changes or clones one (`stopped by the anonymity gate`), and a
  start reads the badge again right before it wakes the qube. A lead wearing
  `qmcp-blocked` is no principal.
- **Moving a qube** into or out of an anonymous project is refused, and so is
  making an anonymous project's model qube serve another project, or giving one
  a model qube another project uses. `project edit`, `project lead` and
  `project firewall` keep an anonymous project's rules.
- Deleting a hidden project keeps `qmcp-hubblind` on its dump sink and model
  qube, which hold its output.
- `gateways.json` entries may carry `upstream`; a registry from 0.9.22 still
  reads. 0.9.22 refuses a registry in which an entry carries it, and a project
  record with the new keys: to roll back, delete every anonymous project
  first, then remove `upstream`, then run this release's `uninstall.sh` (it
  keeps `/etc/qmcp`) before 0.9.22's installer, which leaves
  `qmcp-gate.timer` enabled.

### Fixed

- The window's forms opened shorter than their text since 0.9.22, when it
  started to scroll within the screen: a line was cut in half, a row of a form
  sliced, and a red warning could sit out of view. A form now opens as tall as
  its text, up to the screen's height, and scrolls only beyond that, also after
  a change makes its refusal longer.

## [0.9.22] — 2026-10-08

**Networks, part two: a project's lead can use a self-hosted model.** A
**model qube** runs the model (Ollama, say) with no network and guarded; the
project's lead reaches it on port 11434 through Qubes' `qubes.ConnectTCP`, and
while it is guarded nothing else in AI space reaches it. A lead whose model is
a qube has no network, so a
project can be sealed: a self-hosted model, a lead with no network and workers
on no network. One model qube may serve several projects, and that is a path
between them: Ollama's API has no login and lets any client create, copy and
delete models, so a hijacked lead can change the model another project's lead
uses or pass it data; it is safe only behind an API filter that lets inference
calls through and nothing else, and qmcp ships none. An endpoint given as an
address no longer gets a DNS rule.

### Added

- **Model qubes.** `qmcp project firewall NAME --model-qube QUBE` (and
  `--model-qube` on `project create` and `project lead`) makes a qube the
  project's model qube in one command, in the order that fails toward less
  authority: the slot's model badge comes off any other qube, the lead loses
  its network, the qube leaves p00, loses its network, is guarded and is
  killed if it runs, the record names it (`model_qube`), and only then does it
  wear the slot's new badge, `qmcp-model-pNN`. The kill spares only a qube
  that is already a guarded model qube, of this project or another, whose
  leads may be using it; otherwise no process started in it before, the hub's
  included, runs on. A power state that cannot be read is never taken for
  halted, and a kill that fails stops the command before the record and the
  badge. The kill ends processes, not files: what the hub left in `/home`,
  `/usr/local` or `/rw` (anywhere, in a StandaloneVM) stays, and whatever is
  set to start from there runs at its next start, normally when its lead
  first connects. The command refuses, before changing anything, a qube
  outside AI space (guard it first: the command never brings a qube into AI
  space, so neither can a hub proposal), a template, a disposable template, a
  disposable, a gateway, the hub, a drop box, a lead, a member of any project (a qube in p00
  leaves p00), and a qube whose system comes from a template the hub manages.
  `--model-qube none` takes the slot's model qube away. A qube that already
  serves another project is accepted, and the report warns what sharing it
  means. `qmcp guard`, which ends a model qube's maintenance window, kills it
  too if it runs; guarding one already guarded kills nothing, and it never
  kills a gateway or a template, whatever badge it wears.
- **The rulebook's model lines**: `qubes.ConnectTCP +11434 @tag:qmcp-lead-pNN
  @tag:qmcp-model-pNN allow`, one per project slot, above the guarded-qube
  deny and below the denies into the hub, leads and drop boxes (a new
  ConnectTCP deny into drop boxes), so a model badge on one of those still
  opens nothing. 32 precedence claims (was 27).
- **`qmcp check` fails on a lead whose project's model is a qube but which has
  a network** (given outside qmcp: its project is no longer sealed), and no
  longer advises accepting that lead's rules.
- **`qmcp check` judges model qubes by their badges.** It fails on a model
  badge on a qube with a network (a model server with one is a way out for
  its leads: Ollama fetches a "model" from any host it is told to), outside AI
  space, on a member, lead, template, gateway, drop box or the hub, in p00, on
  a qube whose template the hub manages, or that its slot's record does not
  name;
  and warns on a model qube that is not guarded (the operator's maintenance
  window, `qmcp manage`, which now says so) and a recorded model qube that is
  gone or does not wear its badge.
- **The lead is told its model**: `qmcp.GetPoolStats` gives a lead `model`,
  `model_qube` (`<out-of-scope>` once it has left AI space) and `model_port`
  (11434 with a model qube, else null), and the hub each project's `model`
  and `model_qube`. `qmcp list --json` adds the slots a qube serves as a model
  qube (`model`); `qmcp project list --json` and `project firewall --json` add
  `model_qube`.
- **Proposals take `model_qube`**: `project-create`, `project-lead` and
  `project-firewall` (`none`, in a lead or firewall proposal, takes it away),
  stored only when given, so a
  proposal stored before keeps its fingerprint. Naming a model qube, or taking
  one away, needs the second tick, which names any other project the qube
  already serves and what sharing one means. Hub tools: `model_qube` on
  `qubes_propose_project`, `qubes_propose_lead` and
  `qubes_propose_lead_firewall`.
- **The window**: a lead's model in *New project*, *Change lead* and the lead's
  firewall pane is a remote endpoint or a self-hosted model qube (*Set model
  qube...*, which also takes one away). Choosing a model qube sets the lead's
  network to none; a form that takes a lead's network away for one, or whose
  model qube already serves another project, says so in red before OK, and
  OK refuses if that changed after the form opened. A *Model qubes* group in
  the tree, each project pointing to its model qube, and every model-qube
  failure of `qmcp check` under Needs attention, with a lead with a network
  whose project's model is a qube. The lead-firewall proposal shows the model
  qube now and after. `tests/GUI-CHECKLIST.md` steps 31–37.
- **`tests/test_models.py`**, policy matrix cases for model qubes, and model
  checks in the lead seat (a question to the model through `qvm-connect-tcp`)
  and the red-team suite.

### Changed

- **An endpoint given as an address gets no DNS rule**: "model endpoint only"
  is the endpoint, DNS when the endpoint is a host name the lead must look up,
  and nothing else. A lead set before keeps the rules you accepted, DNS
  included; `qmcp check` warns until you set its model again.
- **A TCP connection from AI space into another qube is refused by our own
  file** (policy D4), not only by Qubes' default one; a later file of yours
  that allowed AI qubes `qubes.ConnectTCP` no longer does. A lead into its own
  model qube is the one exception.
- **The rulebook's section A is reordered and renumbered**: A1 disposables, A2
  exec, A3 the hub, A4 leads, A5 drop boxes, A6 the model lines, A7 guarded
  qubes, A8 a lead's firewall.
- **A lead wearing a model badge is no principal**, like one wearing a member
  badge; a model qube is no lead source and joins no slot.
- **Deleting a project keeps its model qube** and strips the slot's badge from
  it, like the dump sink's.
- A project with a model qube refuses `project firewall --model`, `--rule` and
  `--accept-current`: its lead has no network, and a remote model takes a new
  lead on a network (`project lead ... --lead-netvm NET --model HOST:PORT`),
  which takes the model qube away before the old lead is touched.

### Fixed

- The window's *Guard* confirmation said a qube "becomes guardd"; it now says
  "becomes guarded", and for a model qube, that it still serves its projects
  and is killed if it runs.
- A long red text, such as a shared model qube's warning, made the proposal
  pane and the forms taller than the screen, so the second tick and the OK
  button could not be reached. The text now scrolls within the screen; the
  tick, the command and the buttons stay in view.

## [0.9.21] — 2026-10-05

**Networks, part one: AI qubes get networks only from the gateways you
enroll, and a lead's firewall is yours.** Every network a qube in AI space is
given must be a gateway you enrolled in a new registry; a lead's firewall is
written by dom0 from its model endpoint and changes only when you change it, or
accept the hub's proposal to. **BREAKING:** the registry starts empty, so after
installing over 0.9.20 no AI qube can be given a network, and `qmcp check`
fails on every AI qube (other than a gateway) already on one, until you enroll
the routers AI space uses (`sudo qmcp gateway enroll QUBE`); the hub's spawns
and clones are named `ai-hub-…`; the hub can no longer write a lead's firewall.

### Added

- **The gateway registry**, `/etc/qmcp/gateways.json`, and `qmcp gateway
  list|enroll|set|remove`. An entry is a qube, whether it is anonymising, and a
  label. Enrolling requires a qube that provides network and carries Qubes'
  own marker for applying its clients' firewall rules (the `qubes-firewall`
  feature: the qube's own value, else its template's); it refuses a Whonix
  gateway, a qube whose system comes from a template the hub manages, the hub,
  a drop box, a lead or a project's member, and a qube in AI space that is not
  guarded. `list` says whether each entry is still usable, its upstream, which
  qubes and projects use it, and marks one whose upstream is a Whonix gateway:
  its own firewall rules have no effect there. (Measured on Qubes 4.3.1 with
  Whonix 18: `sys-whonix` applies none of its clients' Qubes firewall rules,
  TCP or DNS, because Whonix hands their traffic to Tor inside the gateway;
  Qube Manager does not warn.) Removing an entry is refused while a project
  lists it or a qube in AI space sits on it, or might (its network cannot be
  read).
- **A lead's firewall is the operator's.** `project create` and `project lead`
  take `--model HOST:PORT`, needed for a lead with a network (a new lead takes
  the project's when none is given) and refused for one without. dom0 writes
  "model endpoint only" (the endpoint over TCP, DNS, and nothing else) into the
  lead once it wears `qmcp-lead`, which already bars the hub's firewall writes,
  and before its slot's lead badge; the record keeps the model and the rules
  qubesd read back as accepted. `qmcp project firewall NAME` shows the model,
  the accepted rules and the live ones; `--model` (for a lead with a network),
  `--rule` (repeatable) or `--accept-current` change them. `--accept-current`
  takes only rules in qmcp's rule format (no `comment` or `expire`, at most
  32); a write that does not read back as set is undone. `qmcp check` fails
  when the live rules of a lead with a network differ from the accepted ones,
  and warns about a lead with a network and no accepted rules (every such
  lead, after this upgrade) until you accept its current rules, or set its
  model or its rules.
- **The `project-firewall` proposal**: a new model for a project's lead, or
  exactly these rules (up to 32). It always needs the second tick, and `show`
  gives the old model, accepted and live rules beside the new ones. Hub tool:
  `qubes_propose_lead_firewall`. A `project-create` whose model no project uses
  today, and a `project-lead` that gives the project a different model
  endpoint, need the second tick too.
- **`project lead --add-old-network`**: with `--keep-old`, adds the old lead's
  network to the worker networks, so it keeps it. The `project-lead` proposal
  takes `add_old_network`, and `project-create` and `project-lead` take
  `model`; each is stored only when given, so a proposal 0.9.20 stored keeps
  its fingerprint (but see the last item under Changed).
- **The hub reads the registry** in `qmcp.GetPoolStats` (`gateways`: name,
  anonymising, label), so it can propose networks by name; and reads name an
  enrolled gateway where they used to say `<out-of-scope>`, with its addresses.
  A lead sees its own worker networks named.
- **The window**: a Gateways tab (the registry, every field of the selected
  gateway, and forms to enroll, change and remove one); on a project and its
  lead, the model endpoint and the accepted and live rules, with forms to set
  the model or the rules (each showing the rules accepted now, live now and
  after OK) or to accept the live rules (accepted and live); and the
  `project-firewall` proposal with its rules one above the other. The project
  and lead forms offer the enrolled gateways (one that no longer qualifies is
  listed, marked and refused), take the lead's model endpoint, and offer
  `--add-old-network` when the old lead is kept.
- `qmcp settings` shows how many gateways are enrolled; `qmcp project list
  --json` adds each project's model and accepted lead firewall.
- **`tests/test_gateways.py`**, and policy matrix cases for leads' firewalls.

### Changed

- **BREAKING: every network an AI qube is given must be enrolled.** A
  project's worker networks, a lead's network, and the hub's birth chain (the
  source's network, the hub's own, then `/etc/qmcp/birth-egress`) take only
  enrolled gateways; whether a network is enrolled is read from the registry
  file, never by looking that name up. A gateway inside AI space no longer
  qualifies by being there.
- **BREAKING: the hub's spawns and clones are named `ai-hub-…`** (Qubes names
  disposables), and `qmcp.GetPoolStats` gives the hub `ai-hub-` as its
  `name_prefix`, and the bare prefix a project's names build on as
  `reserved_prefix`. A name says which space created a qube: `ai-<label>-…` a
  project's lead, `ai-hub-…` the hub. Existing qubes keep their names. The
  hub's creates no longer read the project records.
- **BREAKING: the hub can no longer write a lead's firewall.** The policy's
  A1b denies it `admin.vm.firewall.Set` and `Reload` on a lead; it may still
  read one. 27 precedence claims (was 26).
- **`qmcp manage` and `qmcp guard` refuse a qube on a network that is not
  enrolled** (a gateway's own upstream aside): `qmcp check` would fail on it.
- **A network a member still sits on stays on its project's list:** taking it
  off is refused until no member uses it.
- **A promoted lead keeps its own network**, since no network moves:
  `--lead-netvm` with `--lead-promote` takes only `none`, which disconnects it
  (or the network the qube already has, which changes nothing), and
  `lead_netvm` in a proposal only `none`.
- **An AI qube's network that cannot be read is not taken for "no
  network"**: `qmcp check` reports it as an error (INCOMPLETE), the commands
  that decide on it refuse, and `qmcp list` shows it as `<unreadable>`.
- **A kept old lead** (`project lead --keep-old`) keeps its network only when
  the project lists it; otherwise it loses its network rather than the command
  being refused, unless `--add-old-network` adds it.
- **v0.9.16's `qmcp-egress-locked_*` is no longer carried to a created qube.**
  Nothing reads it, since no network moves; a create strips it like every tag
  in qmcp's vocabulary.
- `projects.json` gains `model` and `lead_firewall`, written only when set, so
  a record without them stays as 0.9.18 to 0.9.20 wrote it.
- The installer stages the two new modules (`gateways`, `firewall`), refuses a
  registry that does not load, and says when none is enrolled.
- **A form says why OK is off where its command was**, under *OK is off:*, in
  orange. Before, the command's line under *Runs:* went blank and the reason
  appeared on the line below it, in the command's own style, where it could be
  read as the command.
- **Proposals still pending from 0.9.20:** a `project-create` that makes a lead
  with a network has no model, so accepting it fails; a `project-lead` takes
  the project's model if it has one by then; one that promotes a qube onto a
  network no longer reads, and is closed with `qmcp proposal reject N`. The
  hub can submit any of them again.

### Fixed

- `qmcp.GetPropertyAIManaged` could return a network address
  (`visible_gateway`, `dns`, …) of a qube whose network could not be read,
  without checking whose addresses they were; that read is now refused.
- A network read that failed with qubesadmin's property-access error (an
  `AttributeError`) could be taken for "no network": in the read-back of a
  create asked for no network; in the source of a clone or disposable, which
  then was born offline instead of refused; and in the hub's own network,
  whose create then fell back to birth-egress. Every such read now fails the
  call.
- The same held for other qube reads in the dom0 library: tags that could not
  be read were taken for none, and a failed read of `provides_network`,
  `template`, `template_for_dispvms` or `default_dispvm` for its default. One
  failure at the wrong moment could let the hub operate a guarded qube or
  remove a lead, clone into p00, spawn without the template's `anon-vm`, or
  slip past the pool cap; could make `qmcp revoke`, removing a lead or
  deleting a project report success with badges left on the qube, `qmcp
  manage` take in a gateway or a dump sink, and a new project reuse a slot
  while a qube's tags could not be read; and could turn `qmcp check` GREEN.
  Each such read now raises, and each decision takes its restrictive answer: a
  service refuses (`read failed`, or as it refuses a qube that does not
  exist), leaves the qube out of its list, or shows the value as
  `<unreadable>`; a command refuses, stops, or goes on without what it could
  not read, and reports the steps it completed; `qmcp check` reports an error
  for each read it could not make; and `qmcp list` and the window show what
  could not be read as `<unreadable>` (a power state as `NA` or `unknown`). A
  qube qubesd says no longer exists is skipped where the fleet is counted. The new
  `tests/test_strict_reads.py` fails the reads these decisions rest on, one at
  a time, and refuses `getattr` with a default, `hasattr` and `_safe` on a
  qube property in the dom0 library, and a `try` that swallows such a read
  unless it is listed with its reason.
- A project's default dump sink name could be no qube name (a label starting
  with a digit makes `42-dump`), so the create failed only after its lead was
  made, and a proposal for it failed at accept. Both are refused first now.

## [0.9.20] — 2026-10-04

**Proposals: the hub asks, the operator accepts.** The hub may now ask for
what only the operator may do: create a project, edit one, add a dump sink,
change or remove a lead, delete a project. It cannot do any of these itself, as
before; nothing changes until the operator accepts the proposal in dom0. The
operator's own commands now go on the audit chain too. Install over 0.9.19; the
policy gains two lines for the hub.

### Added

- **Proposals.** `qmcp.SubmitProposal` (the hub only) stores a proposal: the
  options of one `qmcp project` command, never a plan or a list of commands.
  Five types: `project-create`, `project-edit` (what it adds, removes or sets,
  applied to the record as it is at accept and changing only the entries it
  names, so a later change of the operator's to anything else stands),
  `project-dump`, `project-lead` (remove the lead, or a new one, saying whether
  the old lead stays as a worker; there is no default) and `project-delete`.
  Submitting checks the shape and looks no qube up, so it is no oracle over
  names outside AI space; once the operator accepts, `accepted` or `failed`
  tells the hub whether the names it used exist. dom0 stores its own
  normalised copy in `/var/lib/qmcp/proposals/`; its sha256 is the proposal's
  fingerprint. At most 10 pending; each expires after 7 days.
- **`qmcp proposal list|show|accept|reject`.** `show` gives the stored
  options, the command they are the options of (an edit shows its project
  before and after instead), a delete's plan, and why accepting needs the
  second tick: removing a qube (deleting a project, removing a lead, or
  replacing one without keeping it), a network that neither the hub nor any
  non-gateway qube in AI space uses and no project lists, a promoted lead, or
  a quota that would make the projects' quotas add up to more than the pool
  cap; and a tick, the digest of those reasons. `accept N --sha256 F [--yes
  TICK]` runs the command's own code as the operator, refuses a stored file
  that no longer hashes to `F`, and refuses without `--yes TICK` while the
  second tick is needed, or with a tick given for other reasons than the ones
  it finds now. `reject N` closes a proposal without running anything,
  including one that needs closing (a file that does not read, or an accept
  that never finished, which `qmcp check` warns about); an unreadable decision
  file is kept beside the new one. When the command refuses or fails, the
  accept closes the proposal as `failed`, with the command's report; a refusal
  before it runs (another fingerprint, no second tick) changes nothing.
- **`qmcp.ProposalStatus`** (the hub only): the hub's proposals as state words
  (pending, accepted, rejected, expired, failed) and its own stored copies;
  never the command's report or a reason.
- **A desktop notification** in dom0 for each proposal, with fixed text and the
  proposal's number, never the hub's words: the notification server renders
  markup and links in the body. Best-effort.
- **The hub reads every project's record** in `qmcp.GetPoolStats`: slot,
  label, lead, templates, worker networks, quota, disk used, and whether it
  has a dump sink (never the sink's name, which is outside AI space).
- **Hub tools:** `qubes_propose_project`, `qubes_propose_project_edit`,
  `qubes_propose_dump`, `qubes_propose_lead`, `qubes_propose_project_delete`
  and `qubes_proposals`. A quota may be given as `40G`; the client sends bytes.
  In a proposal's network lists, null means no network, as the records write
  it; `"none"` does too.
- **The window's Proposals tab:** the hub's proposals, newest first, with the
  pending count in the tab's label; the selected one in full (its options, the
  equivalent command or an edit's project now and after, a delete's plan, the
  decision and report once decided) and its title, labelled "written by AI".
  Accept and Reject are forms that show the command they run; Accept's carries
  the fingerprint of the proposal on display. When the second tick is needed
  its reasons are in red and Accept stays off until it is ticked. A proposal
  that needs closing (a file that does not read, or an accept that never
  finished) can be closed there. The Audit tab says the operator's own
  commands are on the log.
- **The operator's own changes are on the audit chain** (caller `operator`):
  every command that changes something, with the command, the names it acts on
  and its options (a quota only as "set"); accepting and rejecting a proposal,
  with its fingerprint. Reads, plans and dry runs leave none, nor does a
  command the argument parser refuses (`migrate`'s `--map` check included) or
  one refused for not running as root; one its own checks refuse leaves a
  line with `ok` false. A rotation now starts the new log as the operator.
- **`tests/test_proposals.py`**, and proposal checks in the policy matrix, the
  red-team suite and the lead seat.

### Changed

- The policy routes `qmcp.SubmitProposal` and `qmcp.ProposalStatus` from the
  hub to dom0; a lead's or any other AI-space call to them is refused by the
  existing deny of every other service addressed to dom0. 26 precedence claims
  (was 24).
- `qmcp check` holds the runtime files the services share with root to the
  `qubes` group: it fails when `/run/qmcp`, its `calls/`, the create lock, the
  proposal store, its lock or the audit log is not that group's and
  group-writable (`calls/` and the create lock were checked for the group's
  write bit only, `/run/qmcp` not at all), when `/run/qmcp` or the proposal
  store is not setgid, when the store is missing, when the audit log is
  missing (the services cannot create it), and when the host has no `qubes`
  group; it warns on a proposal that cannot be read, or whose accept never
  finished.
- tmpfiles declares the proposal store, its lock and the audit log, each
  root:qubes, so a file root creates first can never lock the services out.
- `uninstall.sh` keeps `/var/lib/qmcp` (the proposals) unless `--purge`, and
  backs it up.
- `qmcp project delete NAME` (the plan) names the member qubes it would remove.

### Fixed

- **A `qmcp project` command's exit status was read from its report's text**
  (since 0.9.18): any line holding `NOT ` counted as a failed step, so a
  command that completed on a qube whose name ends in `NOT` could exit 1, and
  the window reported it failed. Failed steps are now recorded as such. Found
  while building proposals, where the same check would have recorded a
  completed accept as failed.
- **A create that failed and could not be undone reported `undone`** (since
  0.9.18): when removing the new lead failed too, the report still said the
  project was undone. It now says `NOT undone` and names what is left.
- **A quota had no upper bound**; past 1 EiB it is refused, and project
  records holding one do not load.
- **The audit log, created by root** (once the operator's commands write to
  it), would have been root's group and closed to the services; root now gives
  a log it has just created to `qubes`.
- `uninstall.sh` named its services in a list of its own, so a service added
  later would have been left installed, and its clean-state check would not
  have noticed. A test now holds the list to the library's.
- The offline suite depended on the umask it ran under: under 022 a check test
  failed (since 0.9.18). Its base now makes the runtime directories as
  tmpfiles does.

## [0.9.19] — 2026-10-02

**The operator's window: the `qmcp` command as a window in dom0, running
the command and nothing else.** Nothing changes for AI space: no service, no
policy line and no tool moved. Install over 0.9.18.

### Added

- **`qmcp-gui`**, in the Qubes menu under Settings > Qubes Tools. A GTK window
  with the tree of AI space and the projects (the hub with p00 and the qubes in
  no slot, each project's lead, workers and sink, templates, gateways, other
  guarded qubes, and Needs attention), the selection's every field, the check
  light with the time it ran, the findings, the last 200 audit lines with
  verify and rotate, and the settings, read-only.
- **Every command that changes something, but `migrate`, is a form**: create,
  edit and delete a project, change or remove its lead, add a dump sink, move a
  qube between slots, manage, guard, revoke, add a qube to AI space, and rotate
  the audit log. Each form shows, under its fields, the exact command OK will
  run; the report afterwards shows the command, its exit status and its
  output. A delete first shows the command's own plan; moving a qube from one
  slot into another needs a tick, and the move form shows whether the qube's
  network is one the project takes. A lead's name is typed after the project's
  name space, shown in front of the field. Replacing a lead asks what happens
  to the old one, with nothing chosen in advance, and every form whose OK
  removes a qube says so in red.
- **It runs the `qmcp` command and nothing else.** Reads run `qmcp ...` as the
  operator's own dom0 user, in JSON wherever the command offers it, and are
  stopped after 120 s; changes run `/usr/bin/sudo -n qmcp ...`, one at a time.
  The window never imports qubesadmin and refuses to run as root. It refreshes
  on open, after every change, and on Refresh.
- **AI-chosen text is shown escaped.** The audit log keeps the names, keys and
  options of every call the hub or a lead makes to a state-changing service
  (never a value being set), refused calls included, up to 128 characters each
  and before they are checked. The
  window shows every string as the command's JSON does: a newline, a bidi
  override or a zero-width character as a visible escape, markup as literal
  text. Its widgets take plain text only, through helpers that refuse anything
  not escaped.
- **It shows authority the way the rulebook computes it.** A qube's place in
  the tree comes from its badges, never its label colour. Needs attention
  holds the qubes whose badges the rulebook acts on against the records: lead
  badges the records do not back, a gateway without `qmcp-guarded` (Guard is
  offered there), a drop box or the hub inside AI space, slot badges outside
  it, two slots, a template in a project. Every other failure is on the Check
  tab.
- **A failed read is never shown as the fleet.** Once a refresh has read
  everything, a later one with a failed read keeps the qubes, records, audit
  lines and settings of the last complete one, and turns every change off until
  a refresh reads everything again. The light and the Check tab always show the
  latest check, or UNKNOWN if it did not answer.
- **`qmcp settings [--json]`**: the hub, the name prefix, the pool and private
  caps, the birth egress, the disk AI space uses, and the version.
- **`qmcp check --json`**, and **`qmcp list --all`**, which adds every qube
  outside AI space but dom0 (with no state). `qmcp list --json` rows add
  `gateway`, `dvmt` and `badges` (the qube's badges in qmcp's vocabulary).
- **`tests/test_gui.py`**: the window's forms driven through the real `qmcp`
  command against the fake qubesadmin, the escaping against hostile text, a
  structural check that no markup API and no unescaped widget text appears
  in the window, and the rule that it cannot go stale: the suite fails on any
  command, option or field of the command that the window neither offers nor
  exempts by name, with a reason. It also fails on a bidi or zero-width
  character anywhere in the tree. **`tests/GUI-CHECKLIST.md`** is the
  click-through for a person.

### Fixed

- **Badges could be left with more authority than a failed command meant**
  (since 0.9.18). The rulebook gives `qmcp-lead-pNN` alone root exec, copy and
  firewall access into a slot's members, and lets a lead reach a qube wearing
  its slot's `qmcp-proj-pNN`, even outside AI space. Badges were removed in
  name order, so a qubesd
  failure part-way could leave a removed lead with its slot badge but not
  `qmcp-lead`, or a revoked member with its slot badge but outside AI space:
  qubes the services refuse but the policy still serves. Every `qmcp project`
  command and `qmcp revoke` now remove the slot badges first and the umbrella
  next, and add them in the reverse order; tests inject the failure between
  the two.
- Promoting one of the hub's qubes to lead with `--keep-old` was refused
  whenever the old lead had the default name, with advice (`--lead-name`) a
  promotion cannot take (since 0.9.18). A promoted lead keeps its own name.
- `uninstall.sh --purge` left the files `qmcp audit rotate` makes
  (`/var/log/qmcp-audit.log.<time>`), and its clean-state check did not name
  them (since 0.9.17). It now backs them up, removes them, and reports any left;
  without `--purge` it says how many it keeps.
- `qmcp audit tail` printed nothing for a log it could not read, as if the log
  were empty; it now says so and exits 1.
- `qmcp project create --quota` and `edit --quota` failed with a bare
  `KeyError` on a unit that is a non-ASCII letter case-folding to an ASCII one
  (U+212A KELVIN SIGN for `k`); sizes now accept ASCII only.

### Changed

- `qmcp project delete NAME` without `--yes` prints its plan without root; it
  never changed anything, and the window shows it before it asks.
- The installer installs `/usr/local/bin/qmcp-gui` and
  `/usr/share/applications/qubes-mcp.desktop`, where the Qubes menu looks;
  the uninstaller removes both and its clean-state check names them.
- `qmcp.cli.build_parser()` holds every command and option, so the window's
  tests can walk it.

## [0.9.18] — 2026-10-01

**Projects: a second kind of principal, the lead, each operating its own
workers in one of 15 project slots.** Nothing is retagged on upgrade: install
over 0.9.17, and the qubes you already manage stay in no slot until you move
them.

### Added

- **Projects.** Sixteen slots: p00 holds the hub's own working qubes, p01–p15
  are projects. A project is a lead, the workers it creates, and optionally a
  dump sink. Its record, in `/etc/qmcp/projects.json` (root-owned, written by
  the operator's command; the installer writes it empty), holds its label, lead,
  approved templates,
  worker networks, disk quota and sink. dom0 writes the badges the rulebook
  routes on: `qmcp-proj-pNN` on a member, `qmcp-lead` and `qmcp-lead-pNN` on a
  lead, `qmcp-dump-pNN` (with `ai-dump`) on a sink.
- **Leads.** A lead calls nine of the ten dom0 services, not the event stream.
  A caller is a lead only while its record names it and it wears exactly that
  slot's lead badges, no member badge, and is not guarded; anything else is
  no principal. It operates only its own members; spawns only from its
  project's approved templates; creates AppVMs and disposables, never a
  disposable template; names them inside its project's space (`ai-<label>-`);
  births them on its project's worker networks (its own network is never
  inherited); and
  stays inside its project's disk quota as well as the pool cap. A name
  outside its project costs it exactly what a missing name costs: one qubesd
  call, the same answer.
- **The rulebook's project slots.** Per slot, a lead runs commands, copies
  files out and reads or writes the firewall in its members and copies files
  into them; members copy among themselves and into their sink, without a
  dialog. New hard denies: nothing in AI space reaches a lead, and the
  drop-box deny now sits above every slot line. The policy is reordered so
  that AI space's general denies come after the lines for leads and members
  (A hard denies, B slots, C leads to dom0, D the rest of AI space, E the hub,
  F copies, G and H the hub's own). 196 rules become 328; the installer checks
  24 claims against the box's policy set, 8 of them new.
- **`qmcp project`**: `list`, `show`, `create` (a lead fresh from a template,
  cloned from one of the hub's own qubes prepared as an agent, or promoted in
  place from the hub's own qubes), `edit`, `lead` (remove the lead and keep the workers, or give the
  project a new one), `dump`, `move` (a qube into p00, a project, or no slot)
  and `delete` (the lead and members go, the sink stays without its badge, and
  the slot's badges are stripped everywhere before it can be reused).
- **Project checks in `qmcp check`**, failing on a member or lead badge
  outside AI space, a sink inside it, a qube in two slots, a slot badge with
  no project, a template in a project, a lead whose badges and record
  disagree, any qube wearing lead badges that is not its slot's recorded lead,
  and a sink that is not its record's; warning on a project without a lead,
  managed AppVMs in no slot, a member on a network off its list, and project
  quotas that add up to more than the pool cap.
- **Authority is checked when the work is done.** A service reads its request
  before it checks the caller, and a create checks its caller again under the
  create lock. Every project command holds that lock too, checks everything
  it can before it changes anything, touches a recorded lead only while it
  wears the slot's lead badge, and reports what it did when it fails part-way;
  `qmcp project delete pNN --yes` finishes a delete that stopped half-way.
- **Suites:** `tests/test_projects.py` (offline), and `tests/project_suite.py`,
  which carries the client and `tests/lead_seat.py` into a lead from the hub
  and runs it there against a real dom0.

### Changed

- **The hub's AppVMs join p00** when it creates them, so copies among the hub's
  own qubes need no dialog. Its disposables, its clones of a project's qube or
  of a lead, templates and disposable templates join no slot. A name the hub
  chooses must lie outside every project's space.
- **The hub cannot remove a lead**; it still starts, stops, clones and runs
  commands in one. Removing or changing a lead is the operator's.
- **Concurrent dom0 calls:** the hub keeps its 8; a lead may hold 4, and all
  leads together 16, in a pool separate from the hub's. Measured on Qubes
  4.3.1, one call costs dom0 about 14 MiB.
- `qubes_list` entries add `slot` and `lead`; `qubes_get_pool_stats` adds
  `name_prefix`, and for a lead reports its project's quota, templates,
  networks and sink instead of the fleet's figures. Tool descriptions now
  describe both callers.
- `qmcp list` shows each qube's slot. `qmcp guard` refuses a lead or a member
  and `qmcp revoke` refuses a lead.
- The anti-goal "No Admin API for AI space" names its one exception: a lead's
  firewall methods on its own members. `CLAUDE.md` now says how the firewall
  layers stack: the egress you choose is the ceiling, and inside it the hub and
  a lead narrow with rules.
- **The create lock is declared in tmpfiles** (`/run/qmcp/create.lock`,
  root:qubes 0660, corrected if it exists) and always opened group-writable.
  The operator's project commands take it as root; created first by root it
  came out 0600 on Qubes 4.3.1 and every create by the services refused.
  `qmcp check` fails when the services cannot write it.

### Fixed

- `tests/seat_suite.py` checked that a copy into a guarded qube is refused by
  copying `/etc/hostname`, which Qubes qubes lack, so the check passed on the
  missing file before the policy was ever asked. It now copies a file it
  writes first.

## [0.9.17] — 2026-10-01

**BREAKING. M1, the core: two states instead of tiers, one shared check, one
installer, a standard-library server.** This release replaces the 0.9.x design
rather than extending it: it deletes 143 files (33,226 lines), adds 36, and
rewrites most of what remains. An installed 0.9.16 must be migrated first, with
the new tree's `python3 -m qmcp.cli migrate` (see "Install, migrate, uninstall"
in `CLAUDE.md`); `deploy/install.sh` refuses to run until it is.

### Changed

- **Two states replace the tier ladder.** A qube in AI space (`ai-managed`) is
  managed (the hub operates it) or guarded (`qmcp-guarded`: listed, read and
  spawned from, never operated). A qube that provides network is guarded
  whatever it carries. `qubes_list` now says which (`guarded`), where 0.9.x hid
  the tier tags.
- **The hub builds templates.** A managed TemplateVM or disposable template is
  the hub's to edit, and it may clone a template it manages; the operator
  guards any template that must stay a clean root.
- **One fail-closed check** (`dom0/qmcp/core.py`) behind every dom0 service: the
  caller must be the hub named in `/etc/qmcp/hub`; at most 8 concurrent calls
  per caller; requests over 64 KiB refused before they are parsed; the caller
  is never its own object; a qube outside AI space costs the same single
  qubesd call as a missing one.
- **One library, one shim.** The dom0 code is a library under
  `/usr/local/lib/qmcp/`; one shim is installed under each `qmcp.*` service
  name. The service names and their JSON shapes are unchanged, apart from the
  `guarded` field in a listing.
- **The rulebook** (`policy/30-mcp-control.policy`) is rewritten around two
  sources, the hub and AI space. New: AI space cannot use Qubes' raw `@dispvm`
  shortcut; cannot reach the hub by any service (in 0.9.x, Filecopy,
  GetImageRGBA, OpenInVM, OpenURL and StartApp reached it through a dialog);
  cannot drive qmcp's in-qube services or put a dom0 desktop notification in
  front of the operator; talks to dom0 only through five boot services and
  Qubes' own clock sync; and is denied every Admin API method qubesd 4.3
  registers, and the policy API. The
  hub gets catch-alls for dom0 and for qubes, with its boot services, clock
  sync and dialogs allowed above them. No dialog-free copy remains: a copy out
  of an AI qube gets the operator's dialog, or is refused into a guarded qube
  or the hub.
- **Strip on create** now also removes `qmcp-guarded`, so a child of a guarded
  template is managed, and every create sets `default_dispvm` to none.
- **Migration keeps 0.9.16's guarded list:** every qube in AI space named in
  `/etc/qmcp/guarded` becomes guarded, and an unreadable list stops the
  migration.
- **Features are an allowlist:** `service.*`, `vm-config.*`, `menu-items`,
  `default-menu-items`. **Properties:** `label`, `memory`, `maxmem`, `vcpus`,
  and `netvm` only to null.
- **The MCP server uses only Python's standard library**: newline-delimited
  JSON-RPC over stdio, protocol versions 2025-06-18, 2025-03-26 and 2024-11-05,
  a worker pool so a long events window never blocks other calls. New
  `qubes-mcp` CLI runs any tool from a shell. fastmcp and its dependencies are
  gone.
- **The audit log** (schema 2) records the caller and the class of the
  exception behind a failed change. A write reads only the end of the log, and
  `qmcp audit rotate` starts a new file anchored on the old head.
- `remove` is a real remove again: tombstones are gone.

### Added

- `qmcp`, the operator's command in dom0: `check` (GREEN / FAILED / INCOMPLETE),
  `list`, `manage`, `guard`, `revoke`, `migrate`, `audit verify|tail|rotate`,
  `version`.
- `deploy/install.sh` and `deploy/uninstall.sh`, replacing every stage
  installer and uninstaller. The installer runs every preflight check before
  changing anything: its options, the fleet's shape, and the policy with
  qrexec's own parser against the box's policy directory, including that no
  file sorting earlier overrides 16 of its claims. It ends with `qmcp check`,
  which repeats both policy checks. The uninstaller removes the policy first
  and ends with a clean-state check that names what it keeps.
- Three suites replacing the 36 stage suites: `tests/test_policy.py` (829
  requests on qrexec's real parser, next to upstream's default policy and a
  permissive one; fails if any of the 196 rules decides nothing),
  `tests/test_dom0.py` (against a fake qubesadmin that copies tags, features
  and `provides_network` as the platform does), `tests/test_server.py`; plus
  `tests/seat_suite.py` and `tests/redteam_suite.py` for a real box (37 of 37
  and 23 of 23 on a test machine running Qubes 4.3.1).

### Removed

- The tier ladder, compat mode, `/etc/qmcp/tier-default` and the flip tooling;
  the guarded list `/etc/qmcp/guarded` (its qubes become guarded on migration);
  the capability kernel and its shadow/strict/enforce modes; tombstones and
  their reaper; the consent daemon; the device attach/detach/list services and
  tools; `qubes_install_pkg`; the production smoke suite; 30 stage installers,
  22 stage uninstallers and 36 stage suites; fastmcp.
- Hub-supplied `guivm`/`audiovm` features and settable `template`, `name`,
  `default_dispvm`.

### Fixed

- A failed rollback is no longer reported as "rolled back".
- No raw exception text reaches a caller from any dom0 service.
- Clone no longer rests on a check that could not see its source's class (the
  0.9.x kernel was never told it): any managed qube may be cloned, templates
  included, and a clone keeps its source's network, so a cloned template stays
  off the network.
- A TemplateVM's netvm no longer decides the network of a qube spawned from
  it; 0.9.16's code let it, against its own documentation.
- `default_dispvm` is operator-only; `preload-dispvm-max` and every other
  unlisted feature are operator-only.
- Every dom0 service caps its request size.
- AI space can no longer get a shell in a disposable through any form of
  `@dispvm`; in 0.9.x the bare keyword gave it root in a networked disposable
  without a dialog. Opening a file or URL in a named disposable outside AI space
  still gets Qubes' own dialog.
- Every AI qube, not only the hub, is explicitly denied the Admin API.
- The public docs describe the code and cite no operator-local files.

## [0.9.16] — 2026-09-30

Two guard/comment fixes carried over from the mcp-control inbox, and a README
refresh to the shipped state of the repo.

### Fixed

- **`install-stage-1.sh`'s stale-tree guard did not guard.** It aborted unless
  every staged wrapper matched `grep -q '_gate('` — but every wrapper has
  carried `_consent_gate(` since Stage I-6, so a v0.9.0 tree satisfied it 8/8,
  and the check that was meant to catch a wrong or stale source tree caught
  nothing. Replaced with a structural check that parses each wrapper's AST and
  requires a module-level `def _gate` **and** at least one call to it; a `def`
  never called, or `_gate(` in a comment, is now refused. Teeth in
  `offline-validate-1-wiring.py` §6 run the installer's own extracted program
  against a reconstructed pre-3c wrapper and assert it is refused, so the guard
  cannot silently regress.

### Changed

- **`qmcp_budget.py` create-lock comment corrected.** It said a failed
  create-lock open is surfaced "to stderr/journal"; a qrexec-invoked dom0
  service's stderr goes to neither the systemd journal nor the calling qube —
  it lands in `/var/log/qubes/qrexec.<caller>.log`. Comment only; the
  audit-loud behaviour it documents is unchanged.
- **README brought up to the shipped state of the repo.** Corrected a
  three-way-contradictory setup path (the published repo has no `public/`
  subdirectory, so every fetch command and install argument now uses
  `~/qubes_mcp`, and the stated installer default is accurate); added the
  missing Stage I-3 install as a prerequisite of the I-4 step; fixed the Stage
  E1 device-enumeration description to reflect the G0 redactor; corrected "two
  backstops" to the four the coupled flip removes; added Stage 3d to the Wave 2
  install order and noted it ships armed; added a Status-table row for Stage
  I-6 and a pointer section for the shipped installers beyond the numbered path
  (G0, the flip, I-6, peer-copy); refreshed the intro, design highlights and
  status prose through Wave 2 / Stage 3d; and retired two stale claims (a
  resolved reviewer ask, and a caveat residual closed in 0.9.9).

## [0.9.15] — 2026-09-27

Hand copying out of an AI qube: `qvm-copy` shows the operator dialog again.

### Fixed

- **`qvm-copy` from any `ai-managed` qube was refused with no dialog.** It
  sends no target — the request is `@default` — and qrexec's `@anyvm` matches
  `@default`, so the last Filecopy rule for AI sources,
  `@tag:ai-managed -> @anyvm deny`, refused it before any `ask` could fire.
  0.9.12 set out to restore hand copying and fixed only the form that names
  its target (`qvm-copy-to-vm`); the operator reported the same failure again.
  The offline suite passed throughout because its simulator modelled only
  named targets.

### Changed

- `policy/30-mcp-control.policy`: that final rule is now
  `@tag:ai-managed -> @anyvm ask`. Copies leaving the umbrella go through the
  normal operator dialog instead of being refused, and `qvm-copy` gets the
  dialog with its usual target list. The 3×3 `ai-exec`+ mesh stays
  dialog-free, the `ai-dump` valve and the `ai-dump -> ai-managed` deny are
  unchanged, and the `@tag:ai-managed -> @tag:ai-managed ask` line is removed
  because the new rule covers it.
- **Corrected reasoning, not only behaviour.** 0.9.12 kept the dialog-free deny
  because an `@anyvm` ask was believed to let an agent learn which qube names
  exist. It does not: qrexec rewrites a target that does not exist to
  `@default`, so a made-up name and a real one produce the same dialog. What
  stays probeable is which names are disposable templates (`@dispvm:<name>`
  fails at once for anything else). The policy comments, `CLAUDE.md` and
  `README.md` now say so.
- `deploy/install-stage-peercopy.sh` rewritten. It checks the Filecopy
  contract with qrexec's own parser — named, made-up and `@default` targets —
  against the box's policy directory with the staged file substituted in,
  before writing anything and again against the installed set. It also keeps
  the tier phase: on a fleet whose `/etc/qmcp/tier-default` reads `ro` it
  installs the shipped file minus exactly the four COMPAT backstops, where the
  old version restored them (the F9 split-brain it caused on a flipped fleet
  on 2026-08-19). `QMCP_ALLOW_UNFLIP=1` keeps the old behaviour on purpose.
- `deploy/offline-validate-G0c.py` (68 checks, was 42): assertions inverted
  with the policy, plus a section that puts the questions to qrexec's real
  parser, with teeth that fail against the 0.9.14 policy. It exits 3
  (INCOMPLETE, not green) when the parser is not importable.
  `deploy/offline-validate-I-4.py` inverted its copy-out assertion the same
  way.
- `deploy/install-stage-G0c.sh` accepts the explicit `@anyvm` rule as `deny`
  or `ask` — the finding it guards is about the rule being ours, not its
  action — and a warning in `install-stage-3d.sh` no longer describes the old
  refusal.
- Three public comments no longer point at an operator-local planning file
  (`dom0-rpc/qmcp_caps.py` — comment only, the module's AST is unchanged —
  `deploy/offline-validate-3a.py`, `deploy/offline-validate-I-4.py`).
- `README.md`: the copy section, the version, a status row for the copy
  dialog, the Stage 2 row's state (its birth egress was verified on hardware;
  the tag stamp offline), and a stale "current work line".

## [0.9.14] — 2026-09-26

Wave 2 Stage 3d — the calling principal is never a legitimate object.

### Added

- `dom0-rpc/qmcp_principal.py` — an unconditional pre-gate refusing any
  mutation whose object is the calling principal (the qrexec source domain),
  decided on shape before any host lookup. Wired into
  `qmcp.{SetProperty,SetFeature,Lifecycle,AttachDevice,DetachDevice}AIManaged`
  ahead of the existence check, the umbrella check, the tier gate, the consent
  gate and `/etc/qmcp/enforce-mode`.
- Two self-target `deny` lines in `policy/30-mcp-control.policy`, for the
  `@tag:`-scoped write methods a dom0 helper cannot reach:
  `admin.vm.firewall.Set` and `admin.vm.firewall.Reload`.
  `admin.vm.firewall.Get` gets none — it is a read.
- An un-flip guard in `install-stage-3d.sh`: a policy-carrying installer now
  refuses to write the shipped policy (which contains the four `@tag:ai-managed`
  COMPAT backstops) over a fleet whose `/etc/qmcp/tier-default` reads `ro`,
  unless `QMCP_ALLOW_UNFLIP=1`. `install-stage-I-4.sh` and `-I-5.sh` already
  refused this; nothing else did.
- Optional `/etc/qmcp/principals` for a fleet with more than one gateway. It
  only ever *adds* to the caller-derived principal, so an absent or malformed
  file cannot unprotect the caller.
- `deploy/{install,uninstall}-stage-3d.sh` and
  `deploy/offline-validate-3d.py` (127 checks).

### Fixed

- **BREAKING** — the mutate-path half of an invariant that was only ever
  enforced on create. I-5 strips tier tags from every created qube so an agent
  cannot mint authority for itself; nothing performed the equivalent check on
  the mutate path, so no wrapper compared its target against the caller. With
  `/etc/qmcp/tier-default` absent — which resolves to compat, and which the base
  install never writes (only the separate flip step, `install-stage-flip.sh`,
  does), so it is the state a fresh install is in — a gateway
  carrying the `ai-managed` umbrella was fully mutable from the AI seat.
  Measured offline: **7 of the 8 settable properties were open on the
  principal**, `name` among them, and renaming the gateway severs every policy
  line that names it literally, unrecoverable without dom0. `netvm` was the
  only one already shut, by the F-2 retarget guard.
  Breaks an adopter who tagged their gateway *and* relies on mutating it
  through qmcp; the breakage is the fix.
- The `README.md` Status heading advertised "Current version: 0.9.0" while the
  changelog stood at 0.9.13 — a false public claim about what the repo is,
  carried since the version scheme was introduced.

### Unchanged, deliberately

- `kill`, `shutdown` and `start` on the principal, and `Clone` with the
  principal as source. The agent runs *as* the principal and already holds code
  execution there, so gating what it can already do from inside deletes nothing
  and reads as a control. The guarded/dominated partition is pinned by the
  offline suite and executed by the installer, so a later stage moving a row
  fails a check rather than quietly inverting the invariant.
- Every read surface. AI can read its own qube from inside it.

### Regression measured on hardware, before release

- **No regression.** The four suites with the most call sites into the five
  changed wrappers, run from the AI seat against the current code: `test-stage-e1`
  6/6 (twice — it exercises the Attach/Detach endpoint loop this stage
  restructured), `test-stage-I-6` 4/4, `test-stage-I-5` 9/0, `test-stage-a` 11/0.
  I-6's `test_2_opaque_refusal_parity` — every refusal byte-identical to
  `{"ok": false, "error": "not found"}` — is the check a new refusal path was
  most likely to break, and it passes. Suites chosen by grepping for call sites
  rather than by judgement; 13 of 16 touch the changed wrappers.
- Pool usage before and after the run is byte-identical (36 507 222 016), so the
  measurement left no fixtures behind to poison the next one.

### Found by exercising the uninstaller on hardware, before release

- **The uninstaller did a PARTIAL REVERT on its error path, and reported that it
  had refused.** Its ordering guard — which correctly refuses to remove the
  fail-closed helper while the 3d wrappers are installed, because that turns
  every guarded call into a refusal fleet-wide — sat *below* the policy half. So
  a plain run stripped the two self-target `deny` lines, then hit the refusal,
  printed "That is an outage, not a revert" and exited 1, leaving the fleet
  code-guarded and policy-unguarded. Measured on hardware: `denies=2` before,
  `denies=0` after a run that reported failure. The preconditions are now
  checked above every mutation, the refusal message says "nothing has been
  changed", and the offline suite pins the ordering against the actual mutating
  commands. Re-tested: the policy file's SHA-256 is byte-identical across a
  refused run.
- **The revert is now drilled end to end**, which for a stage that ships armed is
  the thing that makes it shippable: pre-3d wrappers restored, uninstaller run
  for real (lib removed, denies stripped, daemon healthy), the pre-3d gap
  confirmed *back* from the AI seat — gateway `SetProperty` and `SetFeature`
  returning `ok:true` again — then 3d reinstalled and the gap confirmed closed.
  `QMCP_POLICY_ONLY=1` was exercised separately and its own claim checked: with
  the policy half reverted the wrapper surfaces still refuse, so the two halves
  are genuinely independent rather than merely documented as such.

### Found by two-sided attack audit (dom0 + seat), before release

- **The operator-file read was unbounded — a fail-HANG.** `_read_extra` called
  `fh.read()` with no argument on a path an operator can point anywhere.
  Symlinked to `/dev/zero` on hardware it never returned, so every guarded call
  would hang: a gate that fails neither open nor closed but simply stops
  answering, which for a qrexec service blocks the caller too. Now reads
  `MAX_PRINCIPALS_BYTES + 1` (64 KiB) and treats anything larger as malformed
  rather than truncating, which would silently drop the names past the cap. The
  same bound collapsed the per-call cost of a 200k-line file from **61.4 ms to
  0.2 ms**. Not agent-reachable — the file is dom0-owned — but a guard that can
  hang on operator input is a defect regardless.
- **The `/etc/qmcp/principals` path had never run on hardware**, only in mocks.
  Exercised end-to-end for the first time by the two-sided probe: dom0 plants a
  name, the seat's write to that qube flips from `ok:true` to the opaque
  refusal, and a control confirms it is writable again once the file is
  removed. Sibling latency `-1.7%` against the other refusal classes, so the
  per-call file read introduces no tell of its own.

### Found by adversarial audit ON HARDWARE, before release

- **A latency oracle over `/etc/qmcp/principals`.** The guard originally ran
  before the qubesadmin import, on the argument that deciding "on shape before
  any host lookup" made it constant-time and oracle-free. That was measured
  in-process (0.9% spread) — the wrong boundary. Measured end-to-end from the AI
  seat, a principal-target call returned in **68 ms against ~118 ms for every
  other refusal class**, because it skipped the qubesd round trip the others
  paid: byte-identical messages, a 44% timing tell. On a single-gateway fleet
  that leaks nothing (the agent *is* the principal); with the operator file
  populated it identifies which names the operator listed — dom0-only config, the
  same class the tier tags are deliberately kept unreadable to protect.
  The call site now runs **after** the existence and umbrella checks and still
  before the tier, consent and enforce-mode gates. Every path returns the same
  opaque `not found` as before, so no answer changed; only the cost converged.
  Re-measured on hardware: **−0.7%**. Pinned by the offline suite (which now
  asserts the *later* placement, inverting a check that had pinned the earlier
  one), by the installer's ordering gate, and by
  the end-to-end latency probe run from the AI seat, which is what found it.

### Found by re-audit, before release

- **The guard failed OPEN on an undeterminable caller.** `calling_principal()`
  returns the empty string when `QREXEC_REMOTE_DOMAIN` is absent, empty or
  whitespace-only; `protected_principals()` then returned the empty set and the
  guard refused nothing — in a stage whose every other failure path refuses.
  Worse, the offline suite asserted that behaviour as expected, so the hole had
  a test defending it. A guarded position now refuses when the caller cannot be
  established, while dominated positions stay open so the anti-theatre partition
  survives the fail-closed path. Teeth reconstruct the pre-fix predicate.
- **The optional `/etc/qmcp/principals` file needs mode `0644` and nothing said
  so.** The wrappers run as a non-root dom0 user (uid 1000, group `qubes`), so a
  `root:0600` file is unreadable to them and contributes nothing while looking
  installed. This fails *quiet*, not open — the calling principal stays
  protected and only named siblings are silently lost — but that is exactly the
  class the I-2 permission lesson exists for. Documented in the module, asserted
  in the suite, and reported by the installer, which now warns when the wrapper
  user cannot read the file.
- **A sixth mutating wrapper would have arrived silently unguarded.** The three
  create services were excluded from the guard by a paragraph in a docstring,
  not by an assertion, so nothing checked that the guarded set covered the
  lattice. New `PRINCIPAL_EXCLUDED` names each deliberate exclusion with its
  reason, and both the offline suite and the installer now require every
  `CAP_FULL`-gated service in `qmcp_caps.SERVICE_TABLE` to appear in exactly one
  of guarded-or-excluded — so a new mutation wrapper fails a check until someone
  decides which side it is on. Teeth prove the check notices a hypothetical one.
- **`QMCP_SKIP_POLICY=1` printed "the @tag:-scoped services stay UNGUARDED"
  unconditionally**, which is false on a fleet where an earlier run already
  installed the deny lines. It now reads the live policy and reports the actual
  count. A gate that misreports the state it describes is the defect this stage
  is about.

### Withdrawn before release

An earlier draft of this stage also carried self-target `deny` lines for
`qmcp.RunInAIManaged` and `qmcp.CopyToAIManaged`, justified on the grounds that
they would matter once Stage G1 drops the gateway user's sudo. **Hardware
measurement withdrew them.** dom0's own policy daemon, on a self-call:

```
qmcp.RunInAIManaged+: mcp-control -> mcp-control: allowed to mcp-control
qmcp.RunInAIManaged:  mcp-control -> mcp-control: denied:
                      loopback qrexec connection not supported
```

Policy allowed it and the qrexec transport refused it, because a qube cannot
open a qrexec connection to itself. There is therefore no capability to remove,
and a rule that can never match while reading as a control is exactly the
no-illusion defect this stage is built around. The firewall methods were checked
the same way and are different: `admin.vm.firewall.Get` on the gateway itself
returns bytes identical to the same call on any ai-managed qube, because
`target=@adminvm` sends it to dom0 and that is not a loopback. Those two stayed.

### Note

This stage ships **armed**, unlike every stage since I-6, and the reason is
structural rather than a change of policy: a guard behind
`/etc/qmcp/enforce-mode` is inert under `shadow`, which is the shipped posture
and precisely the state the gap is live in. Reverting it is therefore not one
write — see `deploy/uninstall-stage-3d.sh`, which refuses the ordering that
would black out every guarded call.

## [0.9.13] — 2026-08-19

Documentation only. No code, no policy, no behaviour change.

### Fixed

- The `deploy/` file-layout listing in `CLAUDE.md` omitted
  `install-stage-peercopy.sh`, added in 0.9.12 — docs-vs-code drift of exactly
  the kind the workflow forbids, caught at session close rather than by a
  reader.
- The offline-suite inventory line in the same listing was missing
  `fixes-F1-F5`, `I-3`, `I-5` and `I-5-policy`.
- The listing now says plainly that it is **not exhaustive** and that
  `ls deploy/` is authoritative. It has never listed the G0a..G0e installers,
  the I-6 consent defaults or its systemd unit, and reading it as a complete
  inventory was the mistake — better to state the contract than to keep a list
  that silently rots.

## [0.9.12] — 2026-08-19

Intra-umbrella `qubes.Filecopy` by operator dialog. Policy-only.

### Fixed

- **An operator could not hand-copy a file between two qubes they own, and got
  no dialog explaining why.** G0c replaced the single
  `@tag:ai-managed -> @tag:ai-managed` peer-copy line with the 3×3 tiered mesh
  and left **no compat backstop** — the only tag-scoped surface graduated
  without one (`install-stage-flip.sh` deletes exactly four, and this is not
  among them). Because the qrexec engine matches tags *literally* and cannot
  read `/etc/qmcp/tier-default`, an **untiered** umbrella qube has matched none
  of those lines since G0c, in compat as much as post-flip, and fell to the
  dialog-free deny.

### Changed

- `qubes.Filecopy * @tag:ai-managed @tag:ai-managed ask` — intra-umbrella peer
  copy returns as an **ask**, which is tighter than the pre-G0c `allow` and
  tighter than the backstop G0c should have left. It changes exactly the five
  pairs the mesh missed (elevated→untiered, untiered→elevated,
  untiered→untiered); every pair the mesh already covers keeps its dialog-free
  `allow`, so nothing that works today starts prompting.
  **The target selector is `@tag:ai-managed`, never `@anyvm`, and that is the
  safety argument.** qrexec cannot tell the operator from the agent, so an ask
  is a control only because AI cannot click zenity — a human-attention control.
  What a rule *can* bound is what the agent learns by asking: with `@anyvm` the
  agent names any qube on the host and observes whether a dialog appeared, an
  existence oracle over every out-of-scope qube (the class F-1 closed on the
  create paths). With `@tag:ai-managed` the target set is exactly what
  `qmcp.ListAIManagedQubes` already returns.
- **Leaving the umbrella is unchanged** and still a dialog-free deny. The
  handoff-to-a-vault case uses the `ai-dump` sink that already exists as a
  one-way buffer — no new tag and no second mechanism.

### Added

- `qubes.Filecopy * @tag:ai-dump @tag:ai-managed deny` — the price of
  introducing an ask at all. A misconfigured hybrid (`ai-managed` **and**
  `ai-dump`, the invariant the I-4 installer warns about) would otherwise match
  the new ask as a *source* and be dialogued back into the fleet, defeating the
  Biba valve. This also closes a pre-existing hole: a **pure** sink copying back
  in previously matched no rule here and landed on the Qubes system-default
  `ask` — finding [8]'s fallthrough hazard, in the one direction G0c did not
  cover. `ai-dump` → out-of-umbrella is deliberately untouched, so an operator
  can still drain a buffer by hand.
- `deploy/install-stage-peercopy.sh` — validates the staged policy with the real
  qrexec parser, resolves the whole Filecopy matrix off the staged file and
  aborts before touching `/etc/qubes/policy.d/` if anything drifted, backs up
  the live policy, reloads the daemon, then re-resolves off the **installed**
  file.
- `offline-validate-G0c.py` grows from 23 to 42 checks, including teeth that
  remove each new rule from the parsed set and re-resolve — proving the ask
  restores a capability that was genuinely absent and the deny closes a hole
  that would genuinely open.

## [0.9.11] — 2026-08-19

Wave 2 Stage 3c — the enforcement flip, shipped inert.

### Added

- `deploy/install-stage-3c.sh`, `deploy/uninstall-stage-3c.sh`,
  `deploy/offline-validate-3c.py` (82 checks).
- `_gate()` in all 8 mutation wrappers, replacing Stage 1's `_shadow_note`. It
  composes the wrapper's own capability verdict with the kernel's through
  `qmcp_enforce.effective_verdict`, treats `GATE` as a refusal until Stage 7
  arms that channel, and keeps the I-2 divergence record — carrying `mode` and
  `effective` as well, once a mode is armed.
- `qmcp.LifecycleAIManaged:remove` routes through `qmcp_tombstone.entomb` **when
  enforcing**. The tombstone arms with enforcement rather than with the install,
  in the same predicate, so no ordering of writes can separate the `CAP_EXEC`
  widening from the control that makes it survivable.
- The installer gates behaviourally rather than structurally: it *runs* the
  staged kernel against the decisions this stage changes, *runs* each staged
  wrapper's gate through the mode ladder including both partial-deploy
  directions, and *runs* a real tombstone transition from the installed layout.
  It refuses to install if `/etc/qmcp/enforce-mode` already exists, so the code
  and its arming cannot land in one step.

### Changed

- **BREAKING (behind the flag): `qmcp_caps` now permits `netvm = null`.** Every
  `netvm` write was modelled as escalation-class, which was right while the
  kernel only logged and wrong the moment it decides — both halves of §3.4
  deliberately permit the disconnect as de-escalation. The carve-out is a
  *direction*, not a value, and is opt-in by the caller: a call site that does
  not state the value still gets the refusal. Under `shadow` nothing changes.
- `qmcp.SetPropertyAIManaged` passes the property `value` to the kernel, which
  is what makes the carve-out decidable.
- `deploy/install-stage-1.sh` and `deploy/offline-validate-1-wiring.py` follow
  the hook's rename from `_shadow_note` to `_gate`.

### Removed

- The unreachable `resolved_netvm` branch in `qmcp_caps._decide_inner`. §3.4's
  birth half is enforced in the create wrappers and no caller ever populated the
  key; a branch that reads as an enforcement path and is not one is the
  no-illusion defect. `offline-validate-1.py` pins the cut structurally, and the
  property itself is asserted where it is enforced.

## [0.9.10] — 2026-08-19

`pending` — changelog backfill, retroactive per-commit versions, and the first GitHub release

### Changed
- **Every commit now ships its own version.** Versions 0.9.1 … 0.9.9 are
  assigned retroactively below to commits that were already public, and tagged
  to match. Nothing was rewritten: the history is unchanged and the versions are
  a record laid over it, which is the only honest way to backfill a repo that
  forbids force-pushing.
- **A disclaimer for the reserved-namespace residual** in `README.md`, under
  *Qube naming*. The bounded disclosure it describes is accepted, not
  outstanding, and the README now says so plainly rather than leaving a reader
  to infer it from an installer warning.

## [0.9.9] — 2026-08-18

`761bae1` — close an existence oracle and an egress-retarget bypass found by attack

Found by an adversarial pass against the shipped tree: five findings,
each reproduced against a live fleet before being fixed and re-attacked after.

### Changed
- **BREAKING — qubes created by an agent must be named inside a reserved
  prefix.** `qmcp.SpawnAIManagedQube` and `qmcp.CloneAIManagedQube` now refuse a
  requested name that does not start with the prefix in
  `/etc/qmcp/name-prefix` (absent = `ai-`). The refusal happens on the name's
  *shape*, before dom0's qube list is consulted at all. A create that previously
  succeeded under another naming convention now returns `name must start with
  '<prefix>' …`; set the operator file, or rename the convention.

  This is a security boundary, not tidiness — see the existence-oracle entry
  under **Fixed**. It constrains only what an agent may *ask to create*: a qube
  the operator names anything and tags `ai-managed` is fully usable, and
  disposables keep the platform-generated `disp<N>` names.

- **BREAKING — an agent can no longer retarget a qube's network.**
  `qmcp.SetPropertyAIManaged` refuses a non-null `netvm` write on an ai-managed
  qube. Setting `netvm = null` (disconnecting) remains allowed, mirroring the
  create path's carve-out: de-escalation cannot leak.

  Birth-egress inheritance shipped without this and was worth very little
  without it. With birth enforced and retarget open, an agent could retarget a
  source qube and then *clone* it — and the clone was born on the new path with
  no `netvm` argument for the birth guard to inspect, because inheriting from
  the creation source is precisely what the birth rule is supposed to do. The
  same move through a DispVMTemplate minted disposables on the foreign egress,
  which is the case the rule exists for. The two halves are one guarantee.

### Fixed
- **The create paths were an existence oracle over every qube on the host.**
  Both validated a requested name against dom0's full qube list — not the
  ai-managed subset — and answered `qube '<name>' already exists`, echoing it
  back. An agent could confirm any qube name it could guess, including qubes
  every *read* surface deliberately redacts.

  Fixed by reserving a namespace rather than by rewording the error, and the
  distinction is the substance of the fix. A create has three outcomes: the name
  is free, it is taken by a qube the agent can already enumerate, or it is taken
  by one it cannot. Collapsing the messages leaves the third resolvable by
  subtraction, and the timing separates them regardless — a free name goes on to
  do real work while a taken one returns at once. Restricting *what an agent may
  ask for* is what makes a collision only ever concern a name it could already
  see. One residual, documented and reported by the installer: a qube inside the
  reserved prefix that is not `ai-managed` stays inferable. One namespace
  instead of the whole machine.

- **Raw dom0 exception text no longer reaches the caller.** Eleven sites across
  the three create wrappers forwarded a Python exception string into a
  caller-visible field; one returned dom0's storage pool name, the LVM volume
  path and `lvresize` remediation advice inside an `ok: true` response. Those
  fields now carry fixed vocabulary (`private_resize_failed`, `clone failed`, …)
  and the exception class goes to the dom0 audit chain. The JSON-parse error is
  deliberately unchanged: it echoes the caller's own payload.

- **`private_size` rejects a float and a boolean.** It was validated with
  `int()`, which truncated `1.5` to `1` and — `bool` being an `int` subclass in
  Python — accepted `true` as a byte count. Neither breached the pool cap, since
  the estimate clamps to the default floor, but the documented contract is an
  integer and the surrounding posture is default-deny on input shape.

## [0.9.8] — 2026-08-18

`1239065` — Wave 2 Stage 3b — enforcement-mode flag and production smoke suite, INERT

### Added
- **An operator-owned enforcement-mode flag, shipped inert**
  (`dom0-rpc/qmcp_enforce.py`, `/etc/qmcp/enforce-mode`, absent = `shadow`).
  The switch the enforcement flip is made and unmade with, and the way back: one
  write, no policy reload, no daemon restart. **Three modes rather than two,**
  because this flip is not monotone the way earlier ones were — it narrows the
  escalation class and simultaneously *widens* lifecycle, since an actor that
  can already `rm -rf` inside a qube gains nothing from a separate gate on
  removing it. So `enforce` is not uniformly safer than `shadow`, and a
  malformed flag must not land there. `strict` — allow only what the wrapper
  **and** the kernel allow — is safer than both, which makes it the only correct
  fail-closed target and, in practice, the right first value to arm.

- **A production smoke suite** (`deploy/smoke-production.py`), the gate the
  enforcement flip is required to pass. It reports **four** outcomes, not two:
  `PASS`, `FAIL`, `VACUOUS` (ran, but the fleet's shape means it could not have
  failed) and `NOT-RUN` (needs tooling outside this repository, declared in an
  operator-local conf). Exit `0` GREEN, `2` FAILED, `3` INCOMPLETE — and
  INCOMPLETE is **not** green, because a suite that counts an unrunnable check
  as a pass reports success while part of the gate never ran.

## [0.9.7] — 2026-08-18

`6e6dfaf` — Wave 2 Stage 3a — tombstone mechanism and reaper, INERT

### Added
- **A tombstone and its reaper, shipped inert** (`dom0-rpc/qmcp_tombstone.py`,
  `dom0-rpc/qmcp-tombstone-reaper`, `deploy/install-stage-3a.sh`). The
  compensating control the coming enforcement flip needs, landed ahead of it so
  the window exists before the capability that needs it. An AI-initiated remove
  will, once enforcement flips, halt the qube, add a `qmcp-tombstone_<epoch>`
  marker, strip the umbrella and every privilege tag while carrying restrictions
  forward, then read back and roll back on mismatch. A root systemd oneshot
  reaps on a timer only — never under pool pressure, because an early-reap path
  is one an agent could drive to destroy evidence before the operator reads it.
  `qmcp_budget` now charges tombstones as well as ai-managed qubes: dropping the
  umbrella would otherwise make a tombstone free, and create/remove churn would
  park unbounded disk outside the accounting. Nothing creates a tombstone yet,
  so the summation is byte-identical on a fleet without one.

## [0.9.6] — 2026-08-18

`a4f9ebf` — replace deprecated `load_module()` calls (removed in Python 3.15)

### Fixed
- **Three `SourceFileLoader.load_module()` calls replaced** with the
  `spec_from_loader` + `exec_module` idiom the rest of the tree uses (the I-6
  installer heredoc, and the G0a and G0d validators). The call is removed in
  Python 3.15, so a stage re-install would have aborted on a future interpreter.
  Invisible under a plain `python3`; surfaced by running every validator under
  `-W error::DeprecationWarning`, which is now a standing pre-commit step.

## [0.9.5] — 2026-08-18

`6744bf9` — Wave 2 Stage 2 — ownership, birth tier, birth egress

### Added
- **Ownership, birth tier and birth egress on every create path**
  (`dom0-rpc/qmcp_birth.py`, `deploy/install-stage-2.sh`). A qube created by
  `qmcp.SpawnAIManagedQube` / `qmcp.CloneAIManagedQube` /
  `qmcp.SpawnDisposableAIManaged` is now stamped atomically with the
  `ai-managed` umbrella, `qmcp-owner_<principal>`, the source's tier clamped by
  the operator-owned `/etc/qmcp/birth-ceiling`, and every restriction its source
  carried — then the tag state is **read back** and any mismatch rolls the
  create back.

  A new reserved `qmcp-*` namespace splits tags into two classes with a
  deliberate asymmetry. *Privilege* tags (the tier ladder, the owner tag) are
  **clamped** to the authority held on the source. *Restriction* tags
  (`qmcp-egress-locked_*`, `qmcp-guarded`, and the platform's `anon-vm`) are
  **inherited unconditionally**, because a restriction the clamp can remove is a
  laundering hole: clone the guarded qube, lose the guard. Tags the project does
  not own — an operator's own labels, the platform's `created-by-*` — are left
  untouched.

  Ownership is carried by that stamped tag and **never** by `created-by-*`.
  qubesd stamps `created-by-` with the *calling* domain, which is dom0 for every
  qmcp create, so an AI-spawned qube and an operator-created one are
  byte-identical under it; `disp-created-by-*` is worse, escaping qubesd's guard
  entirely and so forgeable by anything holding `tag.Set`.

  Birth tier reads the source's **literal** tag, not its effective capability,
  and the distinction is load-bearing: while the fleet is in compat an untiered
  qube resolves to `ai-full`, so clamping on the effective value would mint
  permanently-`ai-full` children throughout the migration — qubes that keep full
  authority through the least-privilege flip when everything else drops to the
  read floor. Reading the literal tag keeps this change invisible in compat and
  correct after the flip. Nothing is ever born above its source, and a source's
  tier is operator-assigned because AI cannot write tags.

  This is what makes least privilege *operable*: a created qube is usable by its
  creator with no operator action in between, which is the gap 0.9.0 documented
  as a known limitation.

### Changed
- **BREAKING — a created qube's `netvm` is inherited, not defaulted.** The
  hardcoded `DEFAULT_NETVM = "ai-net-router"` in `qmcp.SpawnAIManagedQube` is
  gone. Birth egress now resolves first-match-wins: the creation source's netvm
  (a clone source or DVMT answers for itself, including when the answer is *no
  network*), else the calling principal's netvm, else the name in
  `/etc/qmcp/birth-egress` (written by `install-stage-c.sh`, which already knows
  it), else the create is **refused**. A `TemplateVM` source is not
  authoritative — a template's netvm is an update path, not a workload egress —
  so template-based spawns inherit the gateway's egress.

  Two real bugs close with it. The constant was fleet-specific and already
  public: on an install whose egress qube is named anything else, every spawned
  qube silently came up with **no network**. And on a fleet with more than one
  egress class it produced the leak the invariant exists to prevent — an agent
  working behind Tor spawning a clearnet qube, which then resolves DNS or checks
  for updates on first boot.

  A caller-supplied `netvm` is accepted only when it equals the inherited value;
  any other value is escalation-class and refused at every tier. Explicit `null`
  remains allowed with no approval, since de-escalation cannot leak.
  **What this does NOT close, stated plainly.** Stage 2 governs **birth** egress
  only. Moving an **existing** qube across egress classes is still permitted at
  `ai-full` — and that is the more dangerous of the two: a newly born qube is
  empty and has nothing to leak, while an existing one may already hold
  Tor-derived data, a session, or an identity. The decision kernel already
  answers `escalation-class` DENY for a `netvm` write, but it runs in shadow, so
  the wrapper still allows it and only the disagreement is recorded. Retarget
  closes when enforcement flips to `decide()`. Until then, "egress is enforced"
  is true of creation and false of mutation.

- **A create whose egress cannot be proven is rolled back.** A failed `netvm`
  assignment used to return `ok: true` with a warning, leaving a tagged qube on
  whatever the system default was — possibly the operator's own upstream. It now
  rolls the qube back. Disposables have their netvm pinned explicitly and read
  back *before* they are ever started, so a mismatch costs a kill and no leak.

- **Removed `_RING_MIN_TIER` from `qubes_mcp/server.py`.** It mapped each ring
  to the tier its write surface needs — accurate, and enforced nowhere. This
  layer runs inside `mcp-control`, the untrusted side; the real check is the
  dom0 helper read across the trust boundary. Nothing above that boundary should
  resemble a control, because a reader who finds a tier table in the server
  reasons about the system's authority from a table that has never denied
  anything, and a comment saying "declarative only" does not survive a skim.

## [0.9.4] — 2026-08-18

`226b3cb` — installer pulls only the first wrapper; operator files ignore comments

### Fixed
- **An installer's multi-file pull archived only the first file** and executed
  the rest. The file list reached the remote shell containing newlines, which it
  read as command separators. Collapsed to one line before it becomes a remote
  command.
- **`/etc/qmcp/tier-default` ignored the `value  # comment` form**, so an
  operator annotating the file the way neighbouring files are annotated got a
  silently malformed value — and malformed fails closed, so the setting appeared
  to do nothing at all.

## [0.9.3] — 2026-08-17

`5732e4e` — Wave 2 Stage 1 — capability decision kernel, shipped SHADOW

### Added
- **A dom0 capability decision kernel, running in shadow mode**
  (`dom0-rpc/qmcp_caps.py`, `deploy/install-stage-1.sh`). `decide(actor,
  service, action, targets)` derives a verdict from a domination lattice rather
  than a hand-authored matrix, resolving first-match-wins: a target outside the
  `ai-managed` umbrella denies; an escalation-class operation denies at every
  tier, forever (tag writes, `provides_network`, `template` retarget, `netvm`,
  `name`, TemplateVM create); a target in the operator's guarded hard class
  gates, checked *before* the domination logic so it can never be argued away;
  an operation that an already-held capability fully dominates is allowed; and
  anything left falls through to the `CAP_*` ladder. The kernel also exposes
  `capabilities()`, `explain()` and `resolve_birth_egress()`.

  **It enforces nothing.** Each of the eight state-changing wrappers asks the
  kernel the same question its `CAP_FULL` gate just answered — on both outcomes
  — and records only a *disagreement*, through its existing single response
  funnel, as a new optional `shadow` field on the hash-chained dom0 audit line.
  The field is **omitted when they agree**, following the same byte-neutral
  contract the `consent` field already had, so an agreeing call's audit line and
  chain hash are identical to before and a wrapper still audits correctly
  against an older `qmcp_audit.py`. A missing or broken kernel changes nothing
  at all: this is the one component in the codebase that fails **open**, because
  it is not a gate — the tier and consent helpers fail closed precisely because
  they are.

  The divergence log is the deliverable. It is dom0-side and unreachable by AI,
  and the later release that flips enforcement onto `decide()` is gated on it
  holding nothing unexplained. Until then two divergences are expected and
  documented: a lifecycle operation on an `ai-exec` target (the kernel allows
  what exec already dominates; the wrapper still refuses) and a `netvm` /
  `template` / `name` property write (the kernel refuses as escalation class;
  the wrapper still allows).

  No policy change, no daemon restart, no new RPC service, no AI-visible
  surface. Covered by `deploy/offline-validate-1.py` (46 checks over the
  lattice) and `deploy/offline-validate-1-wiring.py` (26 checks, which prove
  invariance by running every case twice — kernel loaded and kernel absent —
  and asserting byte-identical responses, and confirm a *raising* kernel changes
  nothing either).

## [0.9.2] — 2026-08-17

`01d1f26` — forbid scoping any gate on `created-by-*` / `disp-created-by-*`

### Changed
- **Documented an anti-goal:** no policy, ownership or gate may ever be scoped
  on `created-by-*` or `disp-created-by-*`. qubesd stamps `created-by-` plus the
  *calling* domain — dom0 for every create this project makes — so the tag
  cannot distinguish an AI-created qube from an operator-created one; and
  `disp-created-by-*` escapes qubesd's own `created-by-` write guard, so anything
  holding `tag.Set` can forge it. Ownership is a wrapper-stamped tag in the
  reserved namespace instead.

## [0.9.1] — 2026-08-17

`d8839b8` — report property reads per property instead of aborting on the first failure

### Fixed
- **Reads no longer discard a whole call over one class-specific property.**
  `qubes_state` and `qubes_props_get` composed `qmcp.GetPropertyAIManaged` per
  property but returned on the FIRST failure, so a StandaloneVM or a TemplateVM
  — neither of which has a `template` property — yielded nothing usable even
  though `power_state`, `netvm` and `provides_network` all read fine. Both tools
  now report per property: `{"ok": true, "values": {...}}` plus an `"errors"`
  map naming only what could not be read. The dom0 wrapper already answered per
  property; the granularity was being thrown away in the MCP layer, so no dom0
  change was needed and the tools stay class-agnostic (no extra round trip to
  learn the klass, and it keeps working for properties added later).
  Opacity is unchanged: when NOTHING reads, the first error is returned
  verbatim, so an out-of-scope or nonexistent qube still collapses to the same
  opaque `"not found"` / `"not found or refused"` it always did. The
  per-property error can only surface alongside a successful read, which itself
  proves the target is inside the umbrella — the same post-scope-check ordering
  the cross-ref and egress refusals follow, so it is no existence oracle.
  Covered by `deploy/offline-validate-0-2.py` (24 checks, including teeth
  asserting the pre-fix control flow fails the same cases).

## [0.9.0] — 2026-08-15

First versioned release. Deliberately **pre-1.0**: the resource axis (tiers) is
complete and enforced, but least privilege is not yet *operable* end to end —
see the create-path note under Known limitations. 1.0.0 is reserved for the
release where an agent can work within least privilege without an operator
action between every create and its first use.

### Added
- `CHANGELOG.md` (this file) and semantic versioning.

### Changed
- **BREAKING — reserved feature namespace.** `qmcp.SetFeatureAIManaged` now
  refuses any feature key beginning with `qmcp` (`DENIED_FEATURE_PREFIXES`),
  alongside the existing operator-only `internal`. A call that previously
  succeeded now returns `feature namespace qmcp* is reserved`; any caller
  setting keys in that namespace must rename them.
  Nothing in the codebase reads a feature to make an authorization decision
  today — exec is gated by the policy tag plus the service file's presence in
  the template — so this is *reservation*, not a fix for a live escalation. It
  ensures the project's own namespace cannot be pre-seeded if a future release
  ever does consult it.

### Fixed
- **Policy-daemon restarts are now verified.** 14 installers restarted
  `qubes-qrexec-policy-daemon` without checking it came back. Run back-to-back,
  the sixth restart inside systemd's 10 s `StartLimitIntervalSec` trips
  `StartLimitBurst` and leaves the unit `failed`; qrexec then falls back to
  spawning `qrexec-policy-exec` per call, which is functional but costs roughly
  7× call latency, forks a dom0 interpreter per call, and breaks inter-qube
  clipboard paste. That failing restart *does* return `rc=1` — the installers
  missed it because they never checked `$?`. Each now clears any prior failure,
  restarts once, waits for `active`, and aborts loudly with recovery
  instructions if the daemon does not return. `install-stage-flip.sh` gets the
  same treatment, and rolls the flip back rather than reporting success on a
  daemon that never came home.
- **`install-stage-flip.sh` could never complete as documented.** It staged its
  candidate policy with `sudo python3` and validated it with unprivileged
  `python3`; dom0's root umask is `0077`, so the staged file was unreadable and
  the flip aborted (fail-closed, but unrunnable). The validator now runs with
  the same privilege that wrote the file, and the script checks for root up
  front instead of failing at the last step.
- **Consistent `SOURCE_PATH`.** Nine installers still defaulted to the
  pre-restructure `/home/user/qubes_mcp`; the rest used
  `/home/user/qubes_mcp/public`. Running the band with default arguments
  installed a mix or failed. All installers now agree. The copy-paste *fetch*
  lines carried the same stale path in every installer and uninstaller header
  and 14 times in `README.md` (42 occurrences); followed verbatim they failed at
  step one with `cat: No such file or directory`. All corrected.
- **`install-stage-a.sh` no longer claims policy is re-read per call.** Its
  completion message said no daemon restart was needed because "qrexec re-reads
  policy on each call". The policy daemon caches — which is the entire reason
  the other 14 policy-writing installers restart it. It now states that and
  gives the command for anyone stopping after Stage A.
- **`install-stage-I-2.sh` no longer dies on a missing venv.** Its final smoke
  requires the MCP server's virtualenv in the source qube, which nothing earlier
  in the band builds, so a clean-room install failed with `rc=127` *after*
  installing the audit log — leaving the one check that proves the non-root
  qrexec write path silently unrun. It now skips loudly and prints how to
  complete the verification.
- **Test suites no longer assume the fleet flip has happened.**
  `test-stage-a.py`, `test-stage-I-5.py` and `test-stage-I-6.py` asserted
  post-flip least privilege unconditionally and therefore reported failures on a
  correct, freshly installed (compat) system, where an untiered qube resolving
  to `ai-full` is the documented default. These suites run from the AI seat and
  by design cannot read `/etc/qmcp/tier-default`, so they now assert
  **coherence**: every CAP_FULL surface on an untiered qube must agree — all
  refused (post-flip) or all allowed (compat). A *mixed* result is the real
  defect and is what fails the run.
- **A stage reinstall could silently un-flip the fleet.** 16 installers write
  `/etc/qubes/policy.d/30-mcp-control.policy` from the shipped, pre-flip
  artifact, which still carries the four `@tag:ai-managed` compat backstops;
  only `install-stage-flip.sh` manages `/etc/qmcp/tier-default`. So after the
  flip, reinstalling any stage restored the backstops while the flag stayed
  `ro`, leaving the two halves of the coupled flip disagreeing — and failing
  **permissive**: exec, file-copy and firewall-write reopened to every umbrella
  qube while the wrapper surfaces kept denying, with nothing to announce it.
  This is the split-brain the I-4 design note warns about, reached by routine
  stage maintenance rather than a partial flip. Those 16 installers now refuse
  to run on a flipped fleet, naming the consequence and pointing at the flip;
  `QMCP_ALLOW_UNFLIP=1` proceeds deliberately with a warning to re-flip
  afterwards.
- Test feature keys renamed off the now-reserved `qmcp-*` namespace: the
  a/I-5/I-6/I-2 probes (`qmcp-a-probe` → `ai-a-probe` and siblings) and
  `test-stage-f1.py`'s `qmcp-test-marker` / `qmcp-test-flag` →
  `ai-test-marker` / `ai-test-flag`.

### Known limitations
- **A created qube is unusable until an operator tiers it.** Create paths strip
  every inherited tier tag (the un-self-escalatability keystone, working as
  designed), so post-flip a newly created qube is untiered and therefore has no
  capability at all — it cannot be started, cloned, retargeted, or executed in.
  Every create-then-use workflow needs an operator action in dom0 in between.
  The consent-and-grant framework is what closes this; until it lands, running
  post-flip is operator-manual for each created qube.
- Consequently there is no single configuration in which the entire shipped test
  suite passes: the create-then-operate suites require capability on qubes they
  just created. Fixture tiering is documented per suite rather than assumed.

## Earlier work (stage-tracked, pre-versioning)

Condensed; the per-stage as-built record is the design document's stage rollout.

- **I-0 … I-6** — graduated authority: pool cap promoted to a hard create-gate;
  read-surface name-leak closed; hash-chained AI-unreachable dom0 audit log;
  tier taxonomy and dom0 resolver; tiers enforced at the policy layer and then
  at the wrapper/exec layer, with create-path tag stripping; consent mechanism
  shipped inert.
- **G0** — gateway input boundary: settable-property allowlist, qrexec
  target-name validation, device enumeration through a dom0 redactor, file-copy
  re-tiered on both endpoints, error-detail masking.
- **A … F3** — the base sandbox: tag-scoped policy and the `qmcp.*` wrapper
  catalog, exec and file transfer, single-egress networking, clone and
  disposable lifecycle, device attach/detach, features, filtered events, and
  AI-scoped disk accounting.
