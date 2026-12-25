# qubes-mcp

**AI agents operating a scoped part of a Qubes OS 4.3 machine.** Agents create qubes, build
templates, run commands and move files; the rest of the machine stays out of their sight. Qubes
provides the isolation. qubes-mcp provides the tools, and the boundary is one qrexec policy file in
dom0 plus one management qube with no network.

> **Threat-model-driven implementation: human-designed boundaries, AI-assisted code. Review from
> Qubes engineers welcome and needed.**

**Status: 2.1.1. No qmcp code runs in dom0.** dom0 holds one policy file, `30-qmcp.policy`, and
nothing else of qubes-mcp. Install, update and uninstall are stock dom0 commands. Everything else
runs in `qmcp-mgmt`, an AppVM with no network. Coming from 1.2? Read *Coming from 1.2?* before you
update: this release needs you to act.

An MCP server runs in one qube, the **hub** (`mcp-control`), and in each project's **lead**. Agents
connect over stdio, usually through SSH. Every tool is a qrexec call: most go to `qmcp-mgmt`'s
services, which decide and call the Admin API; running a command, copying a file out and a
firewall read or write go to the qube or the Admin API directly, decided by the policy.

The design, every guarantee and every residual risk are in [CLAUDE.md](CLAUDE.md).

## The picture

```mermaid
flowchart TB
    AGENT(["AI agent"])
    OP(["You"])
    subgraph DOM0["dom0"]
        POL["30-qmcp.policy<br/>decides every arrow"]
        QD["qubesd<br/>(Admin API)"]
    end
    HUB["mcp-control (hub)<br/>MCP server, standard library only"]
    MGMT["qmcp-mgmt (no network)<br/>11 services, the qmcp command,<br/>the window, every record"]
    subgraph AI["AI space: tag ai-managed"]
        P00["p00: the hub's own qubes"]
        LEAD["a project's lead<br/>(p01 to p15)"]
        WORK["its workers"]
        GUARD["guarded qubes<br/>(clean templates, model qubes)"]
    end
    SINK["dump sinks<br/>(ai-dump, outside AI space)"]
    GW["enrolled routers<br/>(qmcp-use, outside AI space)"]

    AGENT -->|"MCP over SSH or stdio"| HUB
    OP -->|"qmcp, the window"| MGMT
    HUB -->|"E1: 11 services"| MGMT
    LEAD -->|"C: 9 services"| MGMT
    MGMT -->|"M: Admin API on its scope"| QD
    HUB -->|"E2: run (copy out), firewall"| P00
    HUB -->|"E2"| LEAD
    HUB -->|"E2"| WORK
    LEAD -->|"B: run, copy, firewall"| WORK
    LEAD -->|"A6: port 11434"| GUARD
    WORK -->|"B: copy, no dialog"| SINK
    AI -.->|"network"| GW
```

- Every arrow is a qrexec call the policy allows; its section letter is in [CLAUDE.md](CLAUDE.md),
  *The policy file*. A lead reaches a guarded qube only when it is its project's model qube.
- **Dialogs are not drawn.** Outside a project slot, every service stock Qubes 4.3 answers with a
  dialog (file copy, clipboard paste, open in qube, open URL, start app, reading an image with
  `qubes.GetImageRGBA`) takes your dialog: into the hub, a lead, a guarded qube, another project, and from a dump sink back into AI
  space. Inside a slot, copies need no dialog.
- **Always refused, dialog or not:** anything into or out of a held or blocked qube, every call
  into `qmcp-mgmt` or its template but the hub's and the leads' services, Qubes' bare `@dispvm`
  shortcut from AI space, and an anonymous workstation opening anything outside anonymous qubes
  (Whonix's own rule).
- `qmcp-mgmt` may change only qubes wearing `ai-managed`, `qmcp-birth` (qubesd puts it on every qube
  `qmcp-mgmt` creates) or `qmcp-adopt` (you put it on a qube you hand over), and read the routers
  you tagged `qmcp-use`. Everything else is out of its sight, every template outside AI space
  included. It runs no command in any qube.
- Terms: a project is one of 15 **slots** (p01 to p15); p00 holds the hub's own qubes. qmcp marks
  roles and slots with **badges** (tags such as `qmcp-proj-p01`). A qube back from a backup is
  **held** until you review it, and a qube being created, moved or revoked is **blocked**.

## What AI can and cannot do

- **The hub** operates every managed qube in AI space: creates, removes any qube it operates, runs
  commands as root, copies files out, writes firewalls. It cannot operate a guarded qube, write a
  lead's firewall, or change a tag.
- **A lead** operates only its project's workers, from the templates you approved, on the networks
  you listed, inside its names (`ai-<label>-`) and disk quota. It cannot propose.
- **Workers** call no qmcp service. They copy among themselves and into their dump sink with no
  dialog; everything else takes your dialog or is refused.
- **The hub asks, you decide.** A project (with its dump sink or not), a change to one, a lead, a
  lead's firewall, a deletion, a qube in or out of AI space: the hub may only propose these. A dump
  sink for a project that has none is yours to add (`qmcp project dump`). You accept or reject in `qmcp-mgmt`.
- **Networks are yours.** An AI qube sits on a router you enrolled, on a project proxy of its own
  slot, or on none. A lead's firewall is yours.

The full lists, and what stays open, are in [CLAUDE.md](CLAUDE.md), *Trust model* and *Residual
risks, accepted*.

## Tools

| Tool | |
|---|---|
| `qubes_overview` | call it first: who the caller is (hub or lead), its name prefix and disk headroom, and what it may use: projects, routers, the birth egress, templates, model |
| `qubes_list`, `qubes_props_get` | what is in scope, and its properties (a power state among them) |
| `qubes_spawn`, `qubes_clone`, `qubes_remove` | create (AppVM, standalone, disposable template, project proxy), clone, and remove a qube the caller operates, but a lead |
| `qubes_start`, `qubes_shutdown` | lifecycle |
| `qubes_props_set`, `qubes_feature_set` | `label`, `memory`, `maxmem`, `vcpus`, `netvm` only to none; features on an allowlist |
| `qubes_run` | run a command as root in a managed qube; a file copy is `qvm-copy-to-vm -- TARGET PATH` run in the source qube: dialog-free into a member of the same slot (and from a member into its dump sink), your dialog elsewhere |
| `qubes_spawn_disposable` | a disposable; run in it with `qubes_run`, and shut it down yourself: nothing ends it when the session does |
| `qubes_firewall_get`, `qubes_firewall_set` | read a qube's firewall; replace a managed qube's (never a lead's or a guarded qube's; a lead: its workers') |
| `qubes_propose_project`, `_project_edit`, `_lead`, `_lead_firewall`, `_project_delete` | the hub asks for a project (and its dump sink), a change, a lead, a lead's firewall, a deletion |
| `qubes_propose_manage`, `_revoke` | the hub asks for a qube brought in or un-guarded, a qube taken out |
| `qubes_proposals` | the state of the hub's proposals |

The hub and a lead run the same server; `qmcp-mgmt` and the policy scope each call to its caller.
Each description says what the tool is for, how to call it for each use, what its reply and
refusals mean and what to do next. The server also sends the MCP `instructions` at initialize
(what qmcp is, to call `qubes_overview` first, the reach rules, the dialogs, shutting down what an
agent started, how proposals work) and marks each tool read-only, destructive or idempotent with the MCP tool
annotations; `python3 -m qubes_mcp.cli help` prints the same instructions.
Timeouts and the "no answer" reply are in [CLAUDE.md](CLAUDE.md), *In the other AI qubes*. From `~/qubes-mcp` in
the hub, `python3 -m qubes_mcp.cli <tool> key=value ...` runs any tool from a shell.

## Before you start

- Qubes OS 4.3, and a dom0 terminal.
- `debian-13-minimal` installed (for `qmcp-mgmt`'s template), and a Debian template for AI qubes.
- A qube named `sys-usb` (the hub's USB dialog line names it; create an empty one if you have none).
- Python 3.10 or later in the hub's template and each lead's.
- A network you control to reach the hub from your agent's machine (a tailnet, WireGuard), if the
  agent runs elsewhere.
- Disk for AI space, which you cap in step 5.

## Install

Four places: the hub, dom0, `qmcp-mgmt` and AI space. Every dom0 step is a stock Qubes command. The
steps are for the default instance; *A second instance* adds another.

**1. The hub.** Any AppVM with Python 3.10 or later, named `mcp-control` (the policy file names
it). It must not wear `ai-managed`.

```sh
# in dom0
qvm-create --class AppVM --template "$(qubes-prefs default_template)" --label gray mcp-control
```

Nothing to install: the server uses only the standard library and `qrexec-client-vm`. Its code is
the release, which step 2 copies in.

**2. Fetch the release into dom0**, through a fresh disposable, not the hub:

```sh
# in dom0
qvm-run --dispvm=default-dvm --pass-io \
  'curl -fsSL https://github.com/alex-schose/qubes-mcp/archive/refs/tags/v2.1.1.tar.gz' \
  > /tmp/qmcp.tgz
qvm-run --pass-io mcp-control \
  'rm -rf ~/qubes-mcp && mkdir ~/qubes-mcp && tar -xzf - -C ~/qubes-mcp --strip-components=1' \
  < /tmp/qmcp.tgz
```

dom0 only passes this file on: into the hub, into `qmcp-mgmt`'s template, and later into a lead.
With `git` in the hub's template (Qubes' default Fedora template has none), `git clone --branch
v2.1.1 https://github.com/alex-schose/qubes-mcp.git ~/qubes-mcp` in the hub does the same as the
last command.

**3. `qmcp-mgmt`'s template.** A clone of `debian-13-minimal` with `python3-qubesadmin`, GTK for the
window, and `libnotify-bin` with `qubes-notification-agent` so `qmcp-mgmt` can tell you a proposal
is waiting.

```sh
# in dom0
qvm-clone debian-13-minimal qmcp-mgmt-tpl
qvm-run -p -u root qmcp-mgmt-tpl \
  'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y python3-qubesadmin python3-gi gir1.2-gtk-3.0 libnotify-bin qubes-notification-agent'
qvm-run -p -u root qmcp-mgmt-tpl \
  'rm -rf /opt/qmcp-src && mkdir /opt/qmcp-src && tar -xz -C /opt/qmcp-src --strip-components=1' \
  < /tmp/qmcp.tgz
qvm-run -p -u root qmcp-mgmt-tpl 'sh /opt/qmcp-src/deploy/mgmt/install-in-template.sh'
qvm-run -p qmcp-mgmt-tpl 'cat /usr/lib/qmcp/share/30-qmcp.policy' > /tmp/30-qmcp.policy
qvm-shutdown --wait qmcp-mgmt-tpl
```

The installer puts the library, the `qmcp` command, the window, the services and the timers on the
template's root, and makes the state directories Qubes' bind-dirs keeps on `qmcp-mgmt`'s private
volume. It refuses a template where the user becomes root with no password (a full template; a
minimal one is fine) and one without `python3-qubesadmin`. The template has no terminal: install
one the same way (`xterm`), or run every `qmcp` command from dom0 as `qvm-run -p qmcp-mgmt 'qmcp
...'`.

**4. `qmcp-mgmt`, then the policy file.** Every qube the file names exists before it goes in:
`qmcp-mgmt`, its template, the hub, and `sys-usb`. A name the file grants to and no qube holds is a
grant to whoever creates that name.

```sh
# in dom0
qvm-check mcp-control && qvm-check sys-usb
qvm-create --class AppVM --template qmcp-mgmt-tpl --label black --prop netvm='' qmcp-mgmt
qvm-prefs qmcp-mgmt autostart True
qvm-service qmcp-mgmt custom-persist on
qvm-tags qmcp-mgmt add mcp-mgmt
qvm-tags qmcp-mgmt-tpl add mcp-mgmt
qvm-features qmcp-mgmt tag-created-vm-with 'qmcp-birth mcp-ai'
qubes-policy-lint /tmp/30-qmcp.policy
sudo install -m 0644 -o root -g root /tmp/30-qmcp.policy /etc/qubes/policy.d/30-qmcp.policy
qvm-start qmcp-mgmt
```

`custom-persist` is Qubes' own service: with it, a start of `qmcp-mgmt` runs nothing from
`/rw/config` (`rc.local`, `rc.local.d`, bind-dirs files) and keeps neither `/home` nor `/usr/local`;
only the three directories the template names (`/etc/qmcp`, `/var/lib/qmcp`, `/var/log/qmcp`)
survive a restart. So code a compromise leaves behind does not run again. Set from dom0, it is out
of `qmcp-mgmt`'s reach; `qmcp check`'s *persistence* item fails while it is off.

`tag-created-vm-with` makes qubesd put `qmcp-birth` and `mcp-ai` on every qube `qmcp-mgmt` creates,
inside the create call: that is how a new qube enters its scope. `mcp-mgmt` keeps every instance's
AI space and hub out of this `qmcp-mgmt`. If 1.x's `30-mcp-control.policy` is still in
`/etc/qubes/policy.d`, it sorts first: take it out first (*Coming from 1.2?*).

**5. `qmcp setup`**, once (the window: Settings, *Set up...*):

```sh
# in qmcp-mgmt
qmcp setup --pool-cap 1T --private-cap 20G
```

The pool cap is the disk all of AI space may hold; the private cap the largest private volume one
qube may ask for. Setup writes them, an empty project record, and last `/etc/qmcp/hub`. Until then
the services refuse the hub ("caller is not a qmcp principal"). The caps change later with `qmcp
settings set`.

**6. A router and a template.** Use one plain router of your own per kind of network (clearnet,
Tor, a proxy, a VPN), in front of the qube that kind uses for your own work. A qube's firewall rules
are carried out by the qube directly above it, and `sys-whonix` carries out none, so a Tor router
goes in front of it. Enrolling a router is giving it `qmcp-use`.

```sh
# in dom0
qvm-create --class AppVM --template "$(qubes-prefs default_template)" --label red sys-ai-net
qvm-prefs sys-ai-net provides_network True
qvm-prefs sys-ai-net netvm sys-firewall
qvm-tags sys-ai-net add qmcp-use
qvm-clone "$(qubes-prefs default_template)" ai-debian-13   # any Debian template will do
qvm-tags ai-debian-13 add qmcp-adopt
# in qmcp-mgmt
qmcp manage ai-debian-13                    # the hub may build on it; `guard` keeps it a reference
qmcp settings set --birth-egress sys-ai-net # where qubes built from a template go online
```

`qmcp gateway list` shows the enrolled routers and why one does not qualify (it needs Qubes'
`qubes-firewall` marker; a Whonix gateway is refused). An enrolled router stays outside AI space:
`qmcp-mgmt` reads it and writes nothing on it.

AI builds only on templates in AI space: to give it one of yours, clone it in dom0 and hand the
clone over, as above (`qmcp-use` on a template does nothing). Nothing of qubes-mcp is installed in
the qubes AI works in, but for the leads, which run its MCP server as the hub does: commands run
through Qubes' own `qubes.VMShell`. To bring any other qube into AI space, give it
`qmcp-adopt` in dom0, then `qmcp manage QUBE` or `qmcp guard QUBE`. Devices go through Qubes' own
devices widget.

**7. Connect a client.** For Claude Code (`~/.claude.json`):

```json
{
  "mcpServers": {
    "qubes": {
      "command": "ssh",
      "args": ["-T", "user@<mcp-control-host>",
               "cd ~/qubes-mcp && exec python3 -m qubes_mcp"]
    }
  }
}
```

Then, in `qmcp-mgmt`, `qmcp check` should print GREEN.

## The window and the command

Everything you do runs in `qmcp-mgmt` as its user, never as root: the `qmcp` command, or the window
`qmcp-gui`, which is the same command with forms. Add the template's *qubes-mcp* menu entry to
`qmcp-mgmt`'s applications, or start it from dom0:

```sh
# in dom0
qvm-run qmcp-mgmt qmcp-gui
```

Tabs: Qubes (AI space and the projects as a tree, with Needs attention), Proposals, Gateways, Check,
Audit, Settings. Each form shows the command it will run, and the report after. Its border is
`qmcp-mgmt`'s, drawn by dom0. Text AI chose is shown escaped: `\u202e`, never a reversed line.
Every command below has its form; *Add a qube to AI space...* lists the qubes wearing `qmcp-adopt`.

| You want to | Command |
|---|---|
| see if all is well | `qmcp check` (exit 0 GREEN, 1 FAILED, 3 INCOMPLETE) |
| list AI space | `qmcp list` (`--all` for every qube `qmcp-mgmt` sees) |
| change caps, birth egress, audit retention | `qmcp settings set ...` |
| hand a qube over, guard it, or let the hub work in a guarded one for a while | `qmcp manage QUBE`, then `qmcp guard QUBE` when done |
| take a qube out (and remove it) | `qmcp revoke QUBE [--remove]` |
| review a qube back from a backup | `qmcp restored list`, `accept QUBE`, `reject QUBE` |
| work with projects | `qmcp project list|show|create|edit|lead|firewall|dump|move|delete` |
| answer the hub | `qmcp proposal list`, `show N`, `accept N --sha256 F [--yes TICK]`, `reject N` |
| read the audit log | `qmcp audit tail`, `status`, `rotate` |

`qmcp COMMAND --help` lists every option. [CLAUDE.md](CLAUDE.md), *The operator's command*, says
what each one guarantees.

A guarded template's packages are yours to install: in dom0, `qvm-run -p -u root TPL 'apt-get
install -y PKG'` (`dnf install -y PKG` on Fedora), then shut the template down; or `qmcp manage
TPL`, let the hub install them, and `qmcp guard TPL` again. A managed template the hub installs in
itself.

## A first project

A project gets its own lead agent and workers. *New project...* in the window, or:

```sh
# in qmcp-mgmt
qmcp project create osint --lead-template ai-debian-13 --lead-netvm sys-ai-net \
  --model api.anthropic.com:443 --network sys-ai-net --network none --quota 40G --dump
```

The lead is born as `ai-osint-lead`. Its firewall allows its model endpoint (and DNS when that is a host name), nothing else
(`qmcp project firewall osint` shows and changes it). Its workers are named `ai-osint-*`, built from
the approved templates (add more with `--template`), on the listed networks, inside the quota.
`--dump` adds an offline dump sink, `osint-dump`, outside AI space.

Other lead sources: `--lead-clone QUBE` copies one of the hub's qubes you prepared as an agent;
`--lead-promote QUBE` makes one the lead in place; `--lead-class standalone` gives the lead its own
copy of the template's root, so an agent installed in it stays across restarts (and so does what a
compromised agent leaves). A standalone you built yourself joins with `qvm-tags QUBE add qmcp-adopt`
in dom0, then `qmcp manage QUBE` and `qmcp project move QUBE osint`. A lead's template is one in AI
space (`--lead-template`); a guarded one keeps the hub out of the lead's root.

The lead cannot fetch software, so its agent and qubes-mcp come from outside: prepare both in one
of the hub's qubes and use `--lead-clone` or `--lead-promote`, or install the agent in the lead's
template and copy qubes-mcp in from step 2's tarball:

```sh
# in dom0
qvm-run --pass-io ai-osint-lead \
  'mkdir -p ~/qubes-mcp && tar -xzf - -C ~/qubes-mcp --strip-components=1' < /tmp/qmcp.tgz
```

Give the lead's agent its own model key. Its MCP client starts the server in the lead: `cd
~/qubes-mcp && exec python3 -m qubes_mcp`.

**A lead that reads hostile content** (web pages, mail, files from elsewhere) is best run
tool-only, so a model talked round by a page can do no more than the tools let it:

1. Make qubes-mcp the lead's only MCP server.
2. Turn off every tool the client has of its own: shell, file read, write and edit, web fetch and
   search, and any a plugin adds.
3. Keep the model key in the client's configuration. No `qubes_*` tool runs anything in the lead
   itself, so the key and the lead's files are out of the model's reach.
4. Check it: ask the agent to show a file in the lead's home or run `id` there. It should say it has
   no tool for either.

A lead whose model endpoint sits on a shared CDN reaches the other sites on it ([CLAUDE.md](CLAUDE.md),
*Residual risks, accepted*).

Or let the hub ask: its agent calls `qubes_propose_project`, `qmcp-mgmt` shows a notification, and
you read the proposal in the window (what accepting does now, and any second tick) before you accept
or reject it.

## A self-hosted model

A lead can use a model in a **model qube**: guarded, with no network, reached by its leads on port
11434 through `qubes.ConnectTCP`. The lead then has no network either. Set the model qube up while
it is managed and online: the hub can spawn it in p00 from a template it does not manage, on an
enrolled router, with room on its private volume. A qube you set up yourself joins with `qvm-tags
QUBE add qmcp-adopt` in dom0 and `qmcp guard QUBE`, once it has no network or sits on an enrolled
router. With Ollama, as root in the model qube:

```sh
cd /home/user
V=$(curl -fsSL https://api.github.com/repos/ollama/ollama/releases/latest | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])')
B=https://github.com/ollama/ollama/releases/download/$V
curl -fsSL -o sha256sum.txt "$B/sha256sum.txt"
curl -fsSL -o ollama-linux-amd64.tar.zst "$B/ollama-linux-amd64.tar.zst"
want=$(awk '$2 ~ /(^|\/)ollama-linux-amd64\.tar\.zst$/ {print $1}' sha256sum.txt)
got=$(sha256sum ollama-linux-amd64.tar.zst | cut -d' ' -f1)
if [ -n "$want" ] && [ "$want" = "$got" ]; then
  tar --zstd -xf ollama-linux-amd64.tar.zst -C /usr/local --exclude='cuda_*' --exclude='rocm*' --exclude='vulkan*'
else
  echo "checksum MISMATCH: nothing installed"
fi
rm -f ollama-linux-amd64.tar.zst
cat > /rw/config/rc.local <<'EOF'
#!/bin/sh
runuser -u user -- env HOME=/home/user OLLAMA_HOST=127.0.0.1:11434 setsid /usr/local/bin/ollama serve >/home/user/ollama.log 2>&1 < /dev/null &
EOF
chmod 0755 /rw/config/rc.local && /rw/config/rc.local
sleep 5; runuser -u user -- env HOME=/home/user /usr/local/bin/ollama pull qwen2.5:0.5b
```

A qube has no IPv6 route, so a pull can stop at `network is unreachable`; run it again and it
resumes. Then make it the project's model qube. One command takes the lead's network away, takes
the qube out of p00, removes its network, guards it, kills it if it runs, and only then lets the
lead reach it:

```sh
# in qmcp-mgmt
qmcp project firewall osint --model-qube ai-hub-model
```

In the lead, `qvm-connect-tcp 11434:ai-hub-model:11434` makes the model answer on the lead's
`localhost:11434`. To change the model later, take it off its projects (`--model-qube none`), since a
model qube with a network would be its leads' way out, then `qmcp manage` it, and `qmcp guard` it
when done (which kills it). What the hub left in `/home`, `/usr/local` or `/rw` stays.

Use one model qube per project: a shared one is a path between projects ([CLAUDE.md](CLAUDE.md),
*Residual risks, accepted*).

## Operating it

### Updating

Fetch the new release into dom0 (step 2, with the new tag in the URL), push it into the template and run the installer again
(step 3, from `rm -rf /opt/qmcp-src` on), then restart `qmcp-mgmt` and compare the policy file:

```sh
# in dom0, after step 3's commands
qvm-shutdown --wait qmcp-mgmt && qvm-start qmcp-mgmt
cmp /tmp/30-qmcp.policy /etc/qubes/policy.d/30-qmcp.policy
```

When `cmp` reports a difference, lint the new file and install it as step 4 does; `qmcp check`'s
*policy file* item fails until you do. A second instance does the same for itself: step 3's
commands with `qmcp-mgmt-tpl-N` in place of `qmcp-mgmt-tpl`, its file rendered again as *A second
instance* shows and compared with `30-qmcp-N.policy`, and a restart of `qmcp-mgmt-N`. Then:

- **Update the hub's and each lead's `~/qubes-mcp`** from step 2's tarball in dom0 (name the lead
  in place of `mcp-control`; nothing in `~/qubes-mcp` is kept):

  ```sh
  # in dom0
  qvm-run --pass-io mcp-control \
    'rm -rf ~/qubes-mcp && mkdir ~/qubes-mcp && tar -xzf - -C ~/qubes-mcp --strip-components=1' \
    < /tmp/qmcp.tgz
  ```

  A hub that cloned with git runs `git -C ~/qubes-mcp fetch --tags` and then
  `git -C ~/qubes-mcp checkout vX.Y.Z`, the release `qmcp-mgmt` now runs. Then restart the agent's
  MCP client.

Each version's `CHANGELOG.md` entry says what else its update needs. A patch is a fix, a minor
adds (a widening of what AI may do is named in its notes), a major needs you to act beyond these
steps ([CLAUDE.md](CLAUDE.md), *Versioning*).

**Template updates** for AI templates go where Qubes' own `qubes.UpdatesProxy` rule sends them,
usually `sys-net`, past every router you enrolled. To send them elsewhere, tick "update over Tor"
in Qubes' updater settings, or write a `qubes.UpdatesProxy` rule for `@tag:ai-managed` in a policy
file that sorts before Qubes' own.

### The audit log

`/var/log/qmcp/qmcp-audit.log` in `qmcp-mgmt`, a log AI cannot read: every change made
through a service, and every change you make. Commands, copies and firewall writes are decided by
the policy and are not on it.

```sh
# in qmcp-mgmt
qmcp audit tail 50
qmcp settings set --audit-keep-days 365     # default 90; off keeps every rotated log
```

It rotates once a UTC day or past 32 MiB. `echo ram > /etc/qmcp/audit-mode` keeps every line of
the install in RAM only, `none` keeps none. The mode is the install's: work whose lines must stay off
disk runs in its own instance whose mode is `ram` from before its `qmcp setup` (*A second
instance*).

### Backing up and restoring

qmcp has no backup feature and needs none: backups are stock `qvm-backup` in dom0, and all of qmcp's
state is on `qmcp-mgmt`'s private volume, so a backup of `qmcp-mgmt` and `qmcp-mgmt-tpl` carries it.
If you want nightly backups, this is one way that was tested; adapt it or use your own. Once, in dom0:

```sh
(umask 077; head -c 24 /dev/urandom | base64 > pass)    # keep a copy off this machine
sudo install -d -m 0700 /etc/qubes-backup && sudo install -m 0600 pass /etc/qubes-backup/passphrase && rm pass
qvm-run --pass-io BACKUPQUBE 'mkdir -p /home/user/backups'
```

`/etc/systemd/system/qubes-backup.service`, naming each qube to keep (dom0's home only if you name `dom0`):

```ini
[Service]
Type=oneshot
ExecStartPre=/usr/bin/qvm-start --skip-if-running BACKUPQUBE
ExecStartPre=/usr/bin/qvm-shutdown --wait --timeout 120 qmcp-mgmt
ExecStart=/usr/bin/qvm-backup --yes --passphrase-file /etc/qubes-backup/passphrase --dest-vm BACKUPQUBE /home/user/backups qmcp-mgmt qmcp-mgmt-tpl QUBE
ExecStartPost=/usr/bin/qvm-run --pass-io --no-gui BACKUPQUBE 'ls -1t /home/user/backups/qubes-backup-* | tail -n +8 | xargs -r rm --'
ExecStopPost=/usr/bin/qvm-start --skip-if-running qmcp-mgmt
```

`/etc/systemd/system/qubes-backup.timer` holds `[Timer]` `OnCalendar=*-*-* 03:00:00` and `Persistent=true`,
and `[Install]` `WantedBy=timers.target`. Then `sudo systemctl daemon-reload && sudo systemctl enable --now qubes-backup.timer`.

**A running qube is backed up as it was before it last started** (`qvm-backup` warns), so the unit
shuts `qmcp-mgmt` down first (killed if it has not stopped in 120 s) and `ExecStopPost` starts it
again once the run ends, whether the backup succeeded or failed. It stays off for the whole run. While
it is off, calls to its services (creates, proposals, reads) are refused; what the policy alone allows
keeps working, nothing is lost, and its restore check runs again when it starts. Stop any other qube
whose current state you need with its own `ExecStartPre` line.

Each run writes `/home/user/backups/qubes-backup-<date>T<time>` in BACKUPQUBE, which `qvm-backup` does not
start (hence the first line) and never prunes: `ExecStartPost` keeps the newest seven, only after a backup
succeeded. A failed run is a failed unit (`journalctl -u qubes-backup.service`).

**Restoring** is `qvm-backup-restore` in dom0 (`--verify-only` only checks):

```sh
sudo qvm-backup-restore --passphrase-file /etc/qubes-backup/passphrase -d BACKUPQUBE /home/user/backups/qubes-backup-<date>T<time> QUBE
```

It refuses while QUBE exists: remove QUBE first, or add `--rename-conflicting` to get `QUBE-1`.

*Rebuilding a machine.* Restore `qmcp-mgmt`, `qmcp-mgmt-tpl`, the hub and `sys-usb` first, then
install the policy file as *Install*, step 4 does: every qube the file names exists before it goes
in. Then restore the AI qubes and review them as below.

*One qube back.* Accept or reject every qube already held first (`qmcp restored list`), so the list
shows only what you restore. A restored qube keeps its tags, features, template, netvm and label and
gets a new UUID, so `qmcp-mgmt` holds each restored AI qube until you review it: nothing runs in it,
copies into it, starts or changes it, and it reaches nothing; AI can still list it and read its
properties.

```sh
# in qmcp-mgmt
qmcp restored list
qmcp restored accept QUBE      # or --all; qmcp restored reject QUBE takes it out of AI space
```

**Do not restore AI qubes into a running install whose projects have changed.** Until the pass holds
it, normally within 15 seconds, a worker restored months later is routed by its old badges into
whatever project holds its slot now.

### Checking qmcp-mgmt from dom0

The policy cannot say which network or template `qmcp-mgmt` gives an AI qube, and `qmcp-mgmt`
cannot police itself. Compare dom0's view with the window's now and then:

```sh
# in dom0: every qube ever in AI space, its role, network and template; then stray badges
qvm-ls --raw-data --fields NAME,NETVM,TEMPLATE,TAGS | awk -F'|' '{t=","$4","}
  t~/,mcp-ai,/{print (t~/,ai-managed,/ ? (t~/,qmcp-proxy,/ ? "proxy" : "ai") : (t~/,ai-dump,/ ? "sink" : "left-scope")), $1, $2, $3}
  t!~/,ai-managed,/ && t~/,qmcp-(proj|lead|model)-p[0-9][0-9],/{print "stray-badge", $1}
  t~/,qmcp-birth,/ && t!~/,ai-dump,/{print "unfinished", $1}'
```

It matches `mcp-ai`, which `qmcp-mgmt` can put on but never take off, so a qube it dropped from AI
space still shows, as `left-scope`. Every network should be `-`, an enrolled router or a project
proxy; every template one in AI space, but a `sink` line's, which is dom0's default template (a 1.x
lead or worker may still sit on a template of yours).
A `left-scope` qube that is not one you revoked or rejected is a finding. So is every
`stray-badge` line: a qube outside AI space wearing a slot, lead or model badge, which the policy
still routes on (a lead may run commands in it). An `unfinished` line is a qube whose create has
not taken `qmcp-birth` off, and `qmcp-mgmt` may still overwrite its volumes; during a create, or
for a disposable the next pass has not reached, it lasts seconds, so read it again: one that stays
is a finding. For instance N, put its tags (`N-managed`, `N-birth`,
`N-proxy`, `N-dump`, `N-proj`...) in the pattern. dom0's whole footprint is `/etc/qubes/policy.d/30-qmcp.policy`, one file per
further instance.

## Coming from 2.1.0?

2.1.1 moves source files and changes nothing `qmcp-mgmt` or the hub runs: *Updating* is all it needs,
and the policy file is the same.

## Coming from 2.0?

2.1 is a minor release: *Updating*, plus one dom0 command before the restart, which turns on Qubes'
`custom-persist` for `qmcp-mgmt` (step 4 says why; `qmcp-mgmt-N` for a second instance):

```sh
# in dom0
qvm-service qmcp-mgmt custom-persist on
```

From then on `qmcp-mgmt`'s `/home` comes fresh from its template at every start; anything you kept there is still on
its private volume, under `/rw/home` (and `/usr/local`'s under `/rw/usrlocal`), and stays there
unused while the service is on. If this `qmcp-mgmt` may ever have been compromised, clear both once,
since they run again whenever the service is off:
`qvm-run -u root qmcp-mgmt 'rm -rf /rw/home/user /rw/usrlocal/*'`. The policy file changes, so install it
as step 4 does. Then run `qmcp check`: its new *persistence* item names anything left in
`/rw/config` that would run at a start, and says how to remove it.

## Coming from 1.2?

2.0 is a major release: you act beyond *Updating*. There is no import: the qubes keep their tags,
the steps are stock dom0 commands, and you enter the projects again from notes. Between steps 2 and
4 AI qubes have stock Qubes rights and nothing of qmcp runs.

1. **In 1.2.x, write down what the tags do not carry**, then shut down AI space (hub, leads,
   workers), with 1.x's own command, still installed in dom0: `sudo qmcp project list`, `sudo qmcp project show NAME` for each (templates, worker
   networks, quota, dump sink, model), `sudo qmcp project firewall NAME` for each lead with a
   network, and `sudo qmcp gateway list`.
2. **Run 1.2.x's uninstaller**, `sudo bash /tmp/qubes-mcp/deploy/uninstall.sh` from that release's
   tree (unpack it again if a reboot emptied dom0's `/tmp`). It removes the policy file first and leaves tags and features as they are (measured with
   1.2.3). Check that `/etc/qubes/policy.d/30-mcp-control.policy` is gone: it would sort before
   2.0's file and decide `qmcp-mgmt`'s calls.
3. **In dom0, retag.** Take 1.x's routers out of AI space and enroll them: every gateway step 1
   listed, and every other qube in AI space that provides network and wears no `qmcp-proxy`:

   ```sh
   # in dom0
   qvm-ls --raw-data --fields NAME,PROVIDES_NETWORK,TAGS | awk -F'|' '$2=="True" && $3 ~ /(^|,)ai-managed(,|$)/ && $3 !~ /qmcp-proxy/ {print $1}'
   for g in sys-ai-net; do     # every router from step 1 and the line above
     for t in ai-managed qmcp-guarded; do qvm-tags "$g" list | grep -qx "$t" && qvm-tags "$g" del "$t"; done
     qvm-tags "$g" add qmcp-use
   done
   ```

   A template outside AI space is no longer built on: for every approved template step 1 listed
   outside AI space, clone it and hand the clone over (`qvm-clone T ai-T`, `qvm-tags ai-T add
   qmcp-adopt`; in step 4, before `qmcp project create`, `qmcp guard ai-T`), and use the clone in step 4's `--template`. Then
   take off 1.x's suffixed badges, which `qmcp-mgmt` cannot, and put on the markers 1.x never set:
   `mcp-ai` on every AI qube, `mcp-held` on every held or blocked one:

   ```sh
   # in dom0
   for q in $(qvm-ls --raw-list); do
     have=$(qvm-tags "$q" list)
     for t in $(printf '%s\n' "$have" | grep -E '^(qmcp-owner_|qmcp-tombstone_|qmcp-egress-locked_)'); do qvm-tags "$q" del "$t"; done
     printf '%s\n' "$have" | grep -qx ai-managed && qvm-tags "$q" add mcp-ai
     printf '%s\n' "$have" | grep -qxE '[a-z0-9-]*(-blocked|-quarantine)' && qvm-tags "$q" add mcp-held
   done
   ```

   For every dump sink: `qvm-tags SINK add mcp-ai` and `qvm-tags SINK add qmcp-birth`. If 1.x's
   anonymous mode left `qmcp-blocked`, `qmcp-stopped` or `qmcp-quarantine` on the hub, take them off
   (`qvm-tags mcp-control del qmcp-blocked`, and so on), with `qmcp-blocked` or `qmcp-quarantine`
   also the `mcp-held` the loop put on it. The hub is outside `qmcp-mgmt`'s scope, so none comes off
   by itself.
4. **Install 2.0** (*Install*, steps 2 to 5; the hub stays). A 1.x hub under another name needs a
   qube named `mcp-control` before the policy file goes in (create one, or rename the old hub while
   it is halted). Then enter each project again from step 1's notes, with its lead as it is:

   ```sh
   # in qmcp-mgmt
   qmcp settings set --birth-egress sys-ai-net
   qmcp project create research --lead-existing ai-research-lead --model api.example.com:443 --network sys-ai-net --network none --quota 40G --dump
   ```

   Add `--template` from the notes, and the lead's model: `--model HOST:PORT` for a lead with a
   network (refused without it), `--model-qube QUBE` for one with none. The lead gets a new lead's
   firewall (model endpoint, and DNS for a host name); rules you had accepted beyond that go back with `qmcp project
   firewall NAME --rule RULE`. The lead must be shut down. It takes the slot from the lead's badge
   and keeps the lead, its members, its dump sink (with `--dump`, and only under its usual name `<label>-dump`; take a sink's
   badges off in dom0 otherwise) and its model qube; it refuses any
   other badged qube by name, and a slot that has a record. A 1.x project whose lead was removed
   cannot be re-entered: strip its slot badges (`qvm-tags QUBE del qmcp-proj-pNN`, and
   `qmcp-dump-pNN`, `qmcp-model-pNN`) and create it afresh. The window's *New project...* offers
   this as "a lead that already wears its slot's badges".
5. **Update the hub's and every lead's `~/qubes-mcp`** to 2.0, as *Updating* shows, and restart
   each agent's MCP client. A 1.x server calls services `qmcp-mgmt` refuses, and `qmcp check`
   cannot see that: it is GREEN while every call of an old server fails.
6. **Start AI space**, and run `qmcp check`.

What else changes:

- **AI may now remove handed-over and migrated qubes.** 1.2 refused to let AI remove a qube qmcp did
  not create; 2.0 lets the hub, and a lead in its slot, remove any qube it operates, whoever created
  it, but a lead. Guard (`qmcp guard QUBE`) or back up every migrated or handed-over qube that must
  survive. The hub's `qube-revoke` proposal no longer takes `remove`. The `qmcp-owner` feature
  1.2 left on a qube grants nothing and nothing reads it, and a copy no longer carries it.
- **MCP tools removed or renamed**, so an agent's prompts may need changing: `qubes_copy` (run
  `qvm-copy-to-vm -- TARGET PATH` with `qubes_run` in the source qube), `qubes_events` (poll
  `qubes_list`), `qubes_state` (`qubes_props_get`), `qubes_run_disposable`
  (`qubes_spawn_disposable`, then `qubes_run`, then `qubes_shutdown`), `qubes_propose_dump` (a
  sink with `qubes_propose_project`, or ask in the chat), `qubes_propose_open`
  (`qubes_propose_manage`), `qubes_propose_packages` (`qubes_propose_manage` of the template, then
  `qubes_run` in it); `qubes_get_pool_stats` is now `qubes_overview`.
- **Hidden and anonymous projects, anonymous mode and the anonymity gate are gone.** Separation is a
  second instance; an anonymous one is an instance whose only routers anonymise. A 1.x hidden or
  anonymous project's qubes join the default instance, or the other instance if you retag them by
  hand before step 3.
- **A project's own audit mode is gone** (`qmcp project audit`): the install has one mode,
  `/etc/qmcp/audit-mode`. A project whose lines stayed off disk runs in its own instance with mode
  `ram` (*A second instance*). A 1.2 record's `audit` key is read and dropped at the next save;
  until then `qmcp check` fails while that key is `ram` or `off` and the install writes to disk.
- **The gateway registry is gone**: a router is enrolled while it wears `qmcp-use` and provides
  network. `qmcp gateway enroll`, `set` and `remove`, the updates tick and `--updates-via` are gone.
- **`qmcp-use` enrolls routers only.** A template wearing it is out of `qmcp-mgmt`'s sight and
  nothing is built on it (take the tag off; it grants nothing). A record that still approves it
  loads, `qmcp check` warns "approved templates", and spawns from
  it are refused; qubes already built on it keep running and taking commands. A new lead, and
  every approved template, is a template in AI space: clone yours and hand the clone over.
- **Nothing of qubes-mcp lives in the qubes AI works in**, but for the leads, which run its MCP
  server as the hub does, as in 1.x. Commands and copies run through Qubes' own
  `qubes.VMShell` as root, from a qube's first start. 1.x's in-qube services and `qmcp template
  prepare` and `refresh` are gone; the services 1.x wrote into a template's root are never called
  again, and its `qmcp-services` feature means nothing (`qvm-features --unset QUBE
  qmcp-services`). To take the services out of a template 1.x prepared, remove
  `/etc/qubes-rpc/qmcp.RunInAIManaged` and `qmcp.CopyToAIManaged` from it (in a standalone, also
  `/usr/local/etc/qubes-rpc/`), then `qvm-features --unset T supported-rpc.qmcp.RunInAIManaged` and
  `supported-rpc.qmcp.CopyToAIManaged`, which Qubes recorded from them.
- **Template install is gone**: `qmcp template install`, its form and the hub's package proposal.
  `qmcp-mgmt` runs nothing in a qube. A guarded template's packages are installed in dom0, or by the
  hub after `qmcp manage` (*The window and the command*).
- **Gone from the `qmcp` command**: `export`, `import`, `migrate`, `audit verify`. A `qvm-backup`
  of `qmcp-mgmt` carries all state. The audit log has no hash chain any more; old lines still read.
- **`qmcp manage` of a qube outside AI space** needs `qvm-tags QUBE add qmcp-adopt` in dom0 first.
- **Commands run in `qmcp-mgmt` as its user**, with no `sudo`. The window is `qmcp-mgmt`'s.
- **No windows on a guarded qube.** `qmcp open` and `qmcp seal` are gone: `qmcp manage QUBE` gives
  the hub a guarded qube, `qmcp guard QUBE` takes it back. A 1.x `qmcp-open` badge grants nothing;
  `qmcp check` says what takes it off (`qmcp manage` or `qmcp revoke`, or `qvm-tags` in dom0).
- **A copy** (a clone, a standalone, a cloned lead) leaves several properties at Qubes' defaults
  ([CLAUDE.md](CLAUDE.md), *What a copy carries*). No named DispVM.
- **Dialogs.** Outside a slot, AI qubes reach the hub, the leads and guarded qubes by your dialog
  for every service stock Qubes answers with one (*The picture*).

To go back to 1.2.x: uninstall 2.0 (*Uninstall*), then install 1.2.x as its README says. Not drilled.

## A second instance

Separation stronger than a project is a second **instance**: its own policy file
`30-qmcp-N.policy`, `qmcp-mgmt-N`, `qmcp-mgmt-tpl-N`, hub `mcp-control-N`, and every tag, feature
and AI qube name under `N-` (`N` is lowercase letters and digits, a letter first, at most 8, and not a reserved word:
[CLAUDE.md](CLAUDE.md), *Instances*).
Neither instance's AI space or hub reaches the other's `qmcp-mgmt`; between their AI spaces Qubes'
own defaults apply. One release serves every instance.

First check that no qube or tag starts with `N-`, and that `N-` and `ai-` do not start with each
other:

```sh
# in dom0
qvm-ls --raw-data --fields NAME,TAGS | grep -E '(^|[|,])lab-'    # must print nothing
```

Then, for instance `lab`, with the default instance installed:

```sh
# in dom0
qvm-run -p qmcp-mgmt-tpl 'python3 /usr/lib/qmcp/share/instance.py lab /usr/lib/qmcp/share/30-qmcp.policy' \
  > /tmp/30-qmcp-lab.policy
qvm-shutdown --wait qmcp-mgmt-tpl
qvm-clone qmcp-mgmt-tpl qmcp-mgmt-tpl-lab        # carries mcp-mgmt: qvm-tags qmcp-mgmt-tpl-lab list
qvm-create --class AppVM --template qmcp-mgmt-tpl-lab --label black --prop netvm='' qmcp-mgmt-lab
qvm-prefs qmcp-mgmt-lab autostart True
qvm-service qmcp-mgmt-lab custom-persist on
qvm-tags qmcp-mgmt-lab add mcp-mgmt
qvm-features qmcp-mgmt-lab tag-created-vm-with 'lab-birth mcp-ai'
qvm-create --class AppVM --template "$(qubes-prefs default_template)" --label gray mcp-control-lab
qubes-policy-lint /tmp/30-qmcp-lab.policy
sudo install -m 0644 -o root -g root /tmp/30-qmcp-lab.policy /etc/qubes/policy.d/30-qmcp-lab.policy
qvm-start qmcp-mgmt-lab
# in qmcp-mgmt-lab
echo ram > /etc/qmcp/audit-mode      # only for work whose lines must stay off disk
qmcp setup --pool-cap 500G --private-cap 10G
```

Write the mode before `qmcp setup`: its own audit line goes to the mode in place then.

Put qubes-mcp in `mcp-control-lab` as in step 1; its server finds `qmcp-mgmt-lab` from its own
name. A lead of `lab` is started with `cd ~/qubes-mcp && exec env QUBES_MCP_MGMT=qmcp-mgmt-lab
python3 -m qubes_mcp`. Its routers get `lab-use`, a qube or template you hand over `lab-adopt`, and
its AI qubes are named `lab-…`. A router both instances use may wear both use tags. Check in dom0
that no enrolled router is built on a template wearing the other instance's `-managed` tag (`qvm-ls
--raw-data --fields NAME,TEMPLATE,TAGS`): that template is out of this instance's sight.

## Uninstall

Per instance, the policy file first, then its qubes:

```sh
# in dom0
sudo rm /etc/qubes/policy.d/30-qmcp.policy
qvm-shutdown --wait qmcp-mgmt
qvm-remove -f qmcp-mgmt
qvm-remove -f qmcp-mgmt-tpl
```

For instance `lab`: `30-qmcp-lab.policy`, then `qmcp-mgmt-lab` and `qmcp-mgmt-tpl-lab`. The hub and
the AI qubes stay. Tags and features left on qubes grant nothing without the file. To strip the
default instance's tags once no instance is left:

```sh
# in dom0
for q in $(qvm-ls --raw-list); do for t in $(qvm-tags "$q" list | grep -E '^(ai-managed|ai-dump|qmcp-.*|mcp-ai|mcp-held)$'); do qvm-tags "$q" del "$t"; done; done
```

`mcp-ai` and `mcp-held` are shared by every instance: leave them while another runs. The features
(`qmcp-id`, `qmcp-leaving`, and on a qube 1.x made `qmcp-owner`, `qmcp-services` and
`qmcp-owner-kept`) come off with `qvm-features --unset QUBE NAME`. A template 1.x prepared also
carries `supported-rpc.qmcp.RunInAIManaged` and `supported-rpc.qmcp.CopyToAIManaged`, recorded from
the services 1.x wrote into it: *Coming from 1.2?* says how to take both out.

## Troubleshooting

What an agent or a command prints, and what to do. `qmcp check` names most problems itself; start
there.

| You see | It means | Do |
|---|---|---|
| `not found or refused` | The one answer of the hub's transport for a policy refusal, a qube that does not exist, a qube out of scope, a crashed service or `qmcp-mgmt` not running. It is the same on purpose. | `qvm-check --running qmcp-mgmt` in dom0; `qmcp list` for what is in scope. |
| `not found` | `qmcp-mgmt`'s answer for a name that does not exist or is outside the caller's reach; the two look alike on purpose. | `qmcp list`; `qmcp manage` it, or for a lead, add it to the project. |
| `caller is not a qmcp principal` | `qmcp-mgmt` does not take the caller as the hub or a lead: `qmcp setup` has not run, `/etc/qmcp/hub` names another qube, or the lead's record and badges disagree. A hub under another name gets `not found or refused` from the policy. | `qmcp setup`; `qmcp check` names the hub file and each project. |
| `read failed` | `qmcp-mgmt` could not read something the call rests on: the project records (every lead is then refused), a lead's own badges or UUID, or a qube's tags under load. It refuses rather than guess. | Try again; `qmcp check` names what does not read. |
| `pool cap not configured` | No `qmcp setup` yet. | `qmcp setup --pool-cap ... --private-cap ...` |
| `pool cap exceeded`, `project quota exceeded` | AI space, or the project's workers, would pass the cap. | Remove qubes, or `qmcp settings set --pool-cap SIZE`, `qmcp project edit LABEL --quota SIZE`. |
| `private cap not configured`, `private size exceeds per-qube limit` | The create asked for a `private` size the private cap does not allow. | `qmcp settings set --private-cap SIZE`. |
| `no birth egress is set: the operator sets one (qmcp settings set --birth-egress), or ask for netvm null` | A qube built from a template gets the birth egress as its network, and none is set. | `qmcp settings set --birth-egress sys-ai-net`. |
| `netvm must be an enrolled gateway` | The network asked for, or the one a clone source sits on, is not an enrolled router that qualifies. | `qvm-tags ROUTER add qmcp-use` in dom0; `qmcp gateway list` says why one does not qualify. |
| `guarded: reference only` | The qube is guarded. | `qmcp manage QUBE`, and `qmcp guard QUBE` when the hub is done. |
| `held for the operator's review` | The qube came back from a backup or was copied by hand; a notification "qubes-mcp is holding NAME for your review" came with it. | `qmcp restored list`, then `accept` or `reject`. |
| `blocked: the qube is being created, moved, revoked or rejected` | One of those is running, or stopped part-way. | Wait; if it stays, `qmcp check` names what was left. |
| `busy: the qube is being changed; try again` | Another call or command holds the qube's lock. | Try again. |
| `removing a lead takes the operator's approval` | AI never removes a lead. | `qmcp project lead LABEL --remove`, or accept the hub's proposal. |
| `another qmcp instance holds or reaches this qube` | The qube wears another instance's badges. | Use it from that instance. |
| `refused: this caller's audit budget for the day (24 h of qmcp-mgmt's uptime) is spent` | The caller put 20,000 lines on the log in the last day of `qmcp-mgmt`'s uptime. | `qmcp audit status` and `qmcp audit tail --caller NAME`: read what it did. |
| `no answer within N s; the work in the qube may have run, or may still be running` | An in-qube command passed its timeout plus 30 s. | Check the qube before running it again. |
| `qmcp check`: `policy file ... differs from the one this release ships` | dom0's file is not the release's. | Install the release's file (*Updating*). |
| `qmcp check`: INCOMPLETE (exit 3) | A read failed, so the check cannot say GREEN. INCOMPLETE is not green. | The item marked error names the read. |
| The window: changes off, "Could not read: gate: the restore check could not run" | The restore check did not run, so the window acts on nothing. | Refresh; `qmcp gate` in a terminal shows why. |

## Reviewing

This is operator-grade infrastructure for one use case, not a hardened product. The hub is part of
the trust boundary: a compromised hub controls every managed qube. So is `qmcp-mgmt`: a compromised
one controls AI space and can put an AI qube on any network-providing qube or template, which only
*Checking qmcp-mgmt from dom0* shows. Neither reaches dom0 beyond what the policy file grants.

Review from people who know qrexec policy and the Admin API is wanted. The questions are in
**[OPEN_QUESTIONS.md](OPEN_QUESTIONS.md)**. Where this has been discussed:

- Qubes forum thread: <https://forum.qubes-os.org/t/41387>
- qubes-devel review of an earlier design (the design has changed since):
  <https://groups.google.com/g/qubes-devel/c/4NuSqL64DVE>
- Background, the case for putting MCP trust boundaries below the protocol:
  <https://alexschose.com/writing/mcp-trust-boundaries-belong-below-the-protocol.html>

## Tests

From `~/qubes-mcp`, everything but the window's suite (`tests/test_gui.py` opens real windows):

```sh
python3 -W error::DeprecationWarning -m unittest $(ls tests/test_*.py | grep -v test_gui.py | sed 's#/#.#; s#\.py$##')
```

The suites on a real machine, and what each proves: [CLAUDE.md](CLAUDE.md), *Tests*.

## License

MIT; see `LICENSE`.
