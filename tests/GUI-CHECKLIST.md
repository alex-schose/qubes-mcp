# The window, by hand

A click-through of `qmcp-gui` for a person, after any install that changes the
window. `tests/test_gui.py` proves the window's logic offline, against the real
command; this list proves it on a real box, with real hands.

Run it in `qmcp-mgmt`, as its user. Commands marked *in dom0* run in a dom0
terminal; `qmcp ...` commands run in `qmcp-mgmt` (from dom0, `qvm-run -p
qmcp-mgmt 'qmcp ...'`). You need a template a project may approve
(`<template>` below): a TemplateVM in AI space; an enrolled router (`<gateway>`: the Gateways tab lists the
qubes wearing `qmcp-use` that provide network); and `qmcp check` GREEN. A qube
of yours enters `qmcp-mgmt`'s sight only once it wears `qmcp-adopt`, which you
put on in dom0. The names `t1`, `ai-t1h`,
`ai-t1-lead`, `ai-t1-boss` and `t1-dump` must not exist yet. Answer by step
number: "pass", or what you saw instead.

Steps 18 to 21 and 29 play the hub's part as well, so they also need a terminal in
the hub (the qube the Settings tab names under *Hub (fixed at install)*), from
which they send the requests an agent would, to `qmcp-mgmt`. The names `t2`, `t3` and
`ai-t2-lead` must not exist yet. The projects' quotas (*Disk quota* in each
project's details) plus 4 GiB must stay within *Pool cap (all of AI space)* on
the Settings tab: past it, the proposal in step 18 asks for a second tick that
the step does not expect.

Steps 23 to 29 cover the enrolled routers and the leads' firewalls. They also
need: a TemplateVM outside AI space for a router, `<router-template>`, whose
`qvm-features <router-template> qubes-firewall` prints `1` (a router for which
that feature is not on, its own value, else its template's, is not usable); Whonix's
`sys-whonix`, whose `qvm-tags sys-whonix` lists `anon-gateway` (the tag
`qmcp gateway list` reads to mark the gateway in step 25); and a model endpoint, `<model>`, in the form `host:port` with a host name
(not an address, which qubesd states back as `dst4=`), such as
`api.anthropic.com:443`. The names `sys-ai-t4`, `t4`, `t5`, `ai-t4-lead` and
`ai-t5-lead` must not exist yet.

Every form shows, under its fields, the exact command OK will run. Check it
against the step each time; it is the window's promise that what you see is
what runs. While OK is off, that line says why instead, in orange, under
*OK is off:*.

1. **Open it.** In dom0, `qvm-run qmcp-mgmt qmcp-gui`. Then add *qubes-mcp*
   to `qmcp-mgmt`'s applications (its Qube Settings, *Applications*) and open
   it from `qmcp-mgmt`'s entry in the Qubes menu. Expect: the window opens on
   the Qubes tab, with `qmcp-mgmt`'s label colour on its border, and the light
   reads `qmcp check: GREEN` next to the time it ran.
2. **The tree matches the command.** Run `qmcp list` in `qmcp-mgmt`.
   Expect: every qube it lists appears exactly once, under the hub (p00, or no
   slot), a project, Templates, Gateways, Model qubes or Other guarded (Needs
   attention stays empty while the check is GREEN).
3. **Add a qube.** Make one outside AI space, with no network (step 8 moves it
   into a project, which takes a qube with no network or on one of its worker
   networks):
   in dom0, `qvm-create --class AppVM --template <template> --label gray ai-t1h`,
   `qvm-prefs ai-t1h netvm ''` and `qvm-tags ai-t1h add qmcp-adopt`. Press
   Refresh, *Add a qube to AI space...*: its list holds the qubes wearing
   `qmcp-adopt`, and its text names that dom0 line. Choose `ai-t1h`, tick
   *managed* (the form starts on *guarded*), OK.
   Expect: a report window that says done and shows the command it ran;
   `ai-t1h` under the hub's "no slot".
4. **Into p00.** Select `ai-t1h`, *Move...*, choose p00, OK. Expect: it moves
   under p00.
5. **A new project.** *New project...*. Expect OK greyed out while the form is
   incomplete. Fill: label `t1` (the *Lead name* field now shows `ai-t1-` in
   front, and stays empty for the default); the lead a fresh qube from
   `<template>`; worker networks `none` and `<gateway>`, default `none`; quota
   `4G`; OK. Expect: project `t1` with its lead `ai-t1-lead`.
6. **Edit it.** Select the project, *Edit project...*. Expect OK greyed out and
   "nothing changed". Set the quota to `6G`, OK. Expect: the details pane
   reads 6.0 GiB.
7. **A dump sink.** *Dump sink...*, OK. Expect: `t1-dump` under the project.
8. **Across slots.** Select `ai-t1h`, *Move...*, into `t1`. Expect OK greyed
   out until you tick the box saying it leaves
   p00. Tick it, OK. Expect: `ai-t1h` is a worker of `t1`. (It has never run;
   a running qube is refused here, with OK greyed out and a line saying to
   shut it down first, and nothing is killed.)
9. **Change the lead.** Select the project, *Change lead...*. Choose *a fresh
   qube from a template*, *Made from* `<template>`. Expect OK greyed out until
   you choose what happens to the old lead: *The old lead* has no default.
   Choose *remove ...*: expect a red line saying `ai-t1-lead` will be removed
   with everything in it. Change it to *keep ai-t1-lead as a worker*: the red
   line goes. OK: expect a report in which the command refuses, saying the old
   lead keeps the name `ai-t1-lead`. Open *Change lead...* again with the same
   choices, type `boss` into *Lead name* (after the `ai-t1-` shown in
   front), OK. Expect: `ai-t1-boss` leads; `ai-t1-lead` is a worker.
10. **Remove the lead.** *Remove lead...*. Expect a red line saying
    `ai-t1-boss` will be removed with everything in it. OK. Expect: the project
    shows no lead; its workers stay; `ai-t1-boss` is gone.
11. **Revoke.** Select `ai-t1h`, *Revoke...*. The form says it takes the qube
    out of AI space without removing it. OK. Expect: it leaves the tree (it is
    no longer `ai-managed`; `qvm-ls` still lists it).
12. **A hostile name.** In the hub, as a person or an agent might:

    ```sh
    printf '%s' '{"name": "ai-x\u202egnp.exe\nFAKE <b>bold</b>", "action": "start"}' \
      | qrexec-client-vm qmcp-mgmt qmcp.LifecycleAIManaged
    ```

    It is refused. Press Refresh, open the Audit tab. Expect: the newest row
    shows the name on one line, with `\u202e` and `\n` as visible text, never
    reversed or broken across lines, and `<b>` as plain text. Select the row:
    the pane below shows the whole line, still escaped.
13. **Rotate.** Before rotating, expect the Audit tab to hold a line
    with caller `operator` for each change you made in steps 3 to 11 (services
    `qmcp manage`, `qmcp project move`, `qmcp project create` and so on), and
    none for Refresh: the log holds the calls the hub and the leads make to
    state-changing services, and every command of yours that changes
    something. *Rotate...*, OK. Expect the list to hold one line, the rotation,
    with caller `operator`, and the pane under it to name the file the earlier
    lines moved to.
14. **The light.** In dom0, `qvm-tags ai-t1h add qmcp-proj-p09`, then Refresh.
    Expect: `qmcp check: FAILED`, and the Check tab lists the failure first.
    `qvm-tags ai-t1h del qmcp-proj-p09`, Refresh: GREEN again.
15. **Delete the project.** Select it, *Delete project...*. Expect: before
    anything is removed, the form shows the command's own account of what
    will go. OK. Expect: the project and its members are gone, and `t1-dump`
    is kept.
16. **Settings.** The Settings tab shows the hub (fixed at install), the name
    prefix, the caps, the disk AI space uses, the birth egress, the number of
    routers enrolled, the version and the audit settings, and above them *Edit
    settings...* (step 45 uses it) and *Set up...*, greyed out: this
    `qmcp-mgmt` is set up already. The note under the values says the hub is
    fixed at install, and that a router is enrolled by its `qmcp-use` tag,
    which you set in dom0.
17. **Busy.** Start any change, and while it runs, try another button.
    Expect: every action button is greyed out until the first one reports.
18. **A proposal arrives.** In the hub, propose a project as an agent would,
    with markup in its title:

    ```sh
    printf '%s' '{"type": "project-create", "title": "<b>t2</b> for testing",
      "label": "t2", "lead": {"from": "template", "qube": "<template>"},
      "networks": ["none"], "quota": 4294967296}' \
      | qrexec-client-vm qmcp-mgmt qmcp.SubmitProposal
    ```

    Expect a one-line reply with `"ok": true` and `"id": N`; note N. A reply
    with `"ok": false` means the request is malformed (the error names the
    field): fix the command, not the window. Expect a desktop notification
    from `qmcp-mgmt`, "Proposal N from the hub is waiting in the qubes-mcp
    window.", without the title. Press Refresh. Expect the tab to read *Proposals (1)*
    (one more than before, if others are waiting), and the list's top row to
    read N, `pending`, `project-create`, `t2`, with the title as plain text,
    `<b>t2</b> for testing`, never bold.
19. **Read it and accept it.** Select it. Expect the pane to show, among its
    lines: *State* `pending: waiting for you`; *Title (written by AI)* the
    same plain text; *Lead* `a fresh qube from the template <template>`;
    *Worker networks (first is the default)* `["none"]`; *Workers' disk quota*
    `4G` (a quota that is not whole GiB shows in bytes, exactly);
    *Equivalent command* `qmcp project create t2 --lead-template
    <template> --network none --quota 4G`; *Second tick* `not needed: one
    click is enough`. No red text and no tick box below it. Press *Accept...*.
    The form shows `/usr/bin/qmcp proposal accept N
    --sha256` followed by 64 hex digits: compare them with the pane's
    *Fingerprint (sha256)*, which must be the same. OK. Expect a report ending
    in `proposal N: accepted`; the tab count back down by one; the pane reading
    *Decision* `accepted`, with the command's own report under *Report*;
    *Accept...*, *Reject...* and *Close...* all greyed out; and on the Qubes
    tab the project `t2` with its lead `ai-t2-lead`.
20. **The second tick.** In the hub, propose deleting it:

    ```sh
    printf '%s' '{"type": "project-delete", "title": "remove t2", "project": "t2"}' \
      | qrexec-client-vm qmcp-mgmt qmcp.SubmitProposal
    ```

    Refresh, select it. Expect: *Plan* naming `ai-t2-lead`; red text under the
    pane saying accepting it needs the second tick, because it deletes the
    project t2; *Second tick digest*, 64 hex digits; a tick box *I have read
    these reasons*, empty; *Accept...* and *Close...* greyed out, *Reject...*
    not. Tick the box: *Accept...* turns on. Press Refresh: afterwards the box
    is still ticked, since the reasons are the same. Press *Accept...*: the
    command now ends in `--yes` and 64 hex digits, which must be the same as
    *Second tick digest*, and the form repeats the red text. OK. Expect
    `proposal M: accepted`, and `t2` and `ai-t2-lead` gone from the Qubes tab.
21. **A refusal, and a rejection.** In the hub, propose a project whose lead
    template does not exist:

    ```sh
    printf '%s' '{"type": "project-create", "title": "no such template",
      "label": "t3", "lead": {"from": "template", "qube": "no-such-template"},
      "networks": ["none"], "quota": 1073741824}' \
      | qrexec-client-vm qmcp-mgmt qmcp.SubmitProposal
    ```

    Expect `"ok": true`: the hub's request is checked for its shape only,
    never for whether a qube exists. Refresh, select it, *Accept...*, OK.
    Expect a report marked FAILED, with `stopped: 'no-such-template' is not a
    TemplateVM` and then `proposal K: failed`. That is the command refusing:
    nothing was created, and the proposal is closed, *Decision* `failed`; the
    hub may submit it again. Send the same request once more, Refresh, select
    the new proposal, *Reject...*, OK. Expect `proposal L: rejected`, *Report*
    `-`, and nothing created. On the Audit tab, expect a `qmcp.SubmitProposal`
    line with the hub as caller for each of the four requests, and a
    `qmcp proposal accept` or `qmcp proposal reject` line with caller
    `operator` for each of your four decisions.
22. **A proposal that needs closing.** This step damages one file in the
    proposal store on purpose, as a disk fault might, and the window repairs
    it. In `qmcp-mgmt`, with NNNNNN the number L from step 21 written as
    six digits (proposal 4 is `000004`):
    `printf garbage > /var/lib/qmcp/proposals/NNNNNN.decision`.
    Press Refresh. Expect the row of L to read `failed, needs closing`, and the
    Check tab a WARN for *proposal store* naming L. Select it. Expect *Problem*
    `decision file unreadable (JSONDecodeError)`; *Needs closing* saying Close
    records it as failed and nothing in the fleet changes; *Close...* on,
    *Accept...* and *Reject...* greyed out, and no tick box. Press *Close...*:
    the form gives the same reason and shows `/usr/bin/qmcp proposal reject L`. OK. Expect `proposal L: failed`;
    the row reading `failed`; the pane reading *Decision* `failed` and *Report*
    `its decision file did not read; closed by the operator`, with no *Needs
    closing* line; the Check tab's *proposal store* PASS; and
    `ls /var/lib/qmcp/proposals/` in `qmcp-mgmt` listing `NNNNNN.decision.unreadable` beside
    `NNNNNN.decision`: the damaged file is kept, never deleted.
23. **Enroll a router.** Open the Gateways tab. Expect `<gateway>` listed,
    and when selected, *Problem* `none: AI space may use it`, and no button on
    the tab: a router is enrolled in dom0. Make a router of your own, outside
    AI space, in dom0:
    `qvm-create --class AppVM --template <router-template> --label orange sys-ai-t4`,
    then `qvm-prefs sys-ai-t4 provides_network True`,
    `qvm-prefs sys-ai-t4 netvm sys-firewall` and
    `qvm-tags sys-ai-t4 add qmcp-use`. Press Refresh. Expect the list gaining
    `sys-ai-t4` with *Upstream* `sys-firewall`, *In use* `0 qube(s)` and no
    *Notes*; the Settings tab's *Gateways enrolled* one more than before.
24. **Offered in the project forms.** On the Qubes tab, *New project...*.
    Expect *Worker networks* to list `none`, `<gateway>` and `sys-ai-t4`, and
    any other enrolled gateway, and nothing else (no `sys-firewall`, unless you
    enrolled it); *Lead network* the same after its first entry, *not set*.
    Cancel. Then make `sys-ai-t4` stop qualifying, as a template change could:
    `qvm-features sys-ai-t4 qubes-firewall ''`, and Refresh. On the Gateways
    tab, expect its row's *Notes* to read `NOT USABLE: Qubes' qubes-firewall
    feature is not on for it (the qube's own value, else its template's)`, and
    the light `FAILED` (the Check tab's *enrolled gateways*). Back on the Qubes
    tab, *New project...*: type `t9` into *Label*, tick `none` under *Worker
    networks* and type `1G` into *Workers' disk quota*, so OK is on. `sys-ai-t4` is still
    listed, marked NOT USABLE; tick it, OK. Expect a report in which the
    command refuses, `'sys-ai-t4' is enrolled but not usable:` and the same
    reason, and no project `t9`.
    `qvm-features --unset sys-ai-t4 qubes-firewall`, Refresh: the mark is
    gone, and the light is `GREEN` again.
25. **The Whonix mark.** `qvm-prefs sys-ai-t4 netvm sys-whonix`, then Refresh,
    and the Gateways tab. Expect `sys-ai-t4`'s *Notes* to read
    `its own firewall rules have no effect upstream`. Select it: the same text
    in orange under its fields, and *Its upstream ignores its firewall rules*
    starting `yes: its own firewall rules have no effect upstream`. Then
    `qvm-prefs sys-ai-t4 netvm sys-firewall`, Refresh: the mark is gone.
26. **A project with a model.** *New project...*: label `t4`; the lead a fresh
    qube from `<template>`; *Lead network* `sys-ai-t4`; worker network `none`;
    quota `4G`. Expect OK greyed out, saying a lead with a network needs its
    model endpoint, and the line *The lead's network* saying the lead will be
    on `sys-ai-t4`. Type `<model>` into *Lead's model endpoint*: the command
    now holds `--lead-netvm sys-ai-t4 --model <model>`. OK. Expect project `t4`
    with its lead `ai-t4-lead`. Select `t4`. Expect *Lead's model endpoint*
    `<model>`; *Lead firewall you accepted* three lines: the endpoint
    (`action=accept dsthost=... proto=tcp dstports=...`, qubesd's own
    spelling), `action=accept specialtarget=dns`
    and `action=drop`; *Lead firewall* `read at` a time; *Rules it has now
    (live)* the same three lines; *Live rules are the ones you accepted* `yes`.
    *Set lead model...* and *Set lead rules...* are on, *Accept current
    rules...* greyed out. Select `ai-t4-lead` in the tree: the same lead
    firewall lines and buttons.
27. **Set the rules; the check stays green.** Select `t4`, *Set lead
    rules...*. Expect *Rules, one per line* to hold the three accepted rules,
    and under it three columns: *Accepted now*, *Live now*, *After OK*. On a
    new line above `action=drop` type
    `action=accept proto=tcp dsthost=example.com dstports=443`: *After OK*
    shows four lines. On a line of its own type `action=allow`: OK greys out,
    saying a rule's action is accept or drop. Delete that line. OK. Expect a
    report ending `ai-t4-lead's firewall set (4 rules)`; *Rules you accepted*
    and *Rules it has now (live)* four lines each, *Live rules are the ones you
    accepted* `yes`; the light still `GREEN`.
28. **A lead with no rules accepted.** *New project...*: label `t5`, the lead
    a fresh qube from `<template>`, *Lead network* `none`, worker network
    `none`, quota `1G`. Type `<model>` into *Lead's model endpoint*, OK: expect
    a report in which the command refuses, saying a lead with no network
    reaches no model endpoint. Open the form again with the same choices and
    the field empty, OK. Select `t5`: *Set lead model...* and *Set lead rules...* are on.
    Press *Set lead model...*, type `<model>`, OK: expect a report in which the
    command refuses, `ai-t5-lead has no network, so it reaches no model
    endpoint; set its rules, or give the project a new lead on a network`.
    Then give that lead a network by hand, in dom0:
    `qvm-prefs ai-t5-lead netvm sys-ai-t4`. Refresh.
    Expect the Check tab to hold a WARN *lead firewalls not accepted* naming
    `t5: ai-t5-lead`, and the light still `GREEN` (a warning is not a
    failure). Select `t5`: *Rules you accepted* `none on record`, *Rules it
    has now (live)* the qube's own rules (Qubes gives a new qube
    `action=accept`), *Accept current rules...* on. Press it: the form shows
    *Accepted now* `none on record` beside *Live now*, and the command
    `/usr/bin/qmcp project firewall t5 --accept-current`.
    OK. Expect *Live rules are the ones you accepted* `yes`, the WARN gone,
    and *Accept current rules...* greyed out. Then *Set lead model...*: OK is
    greyed out until you type `<model>`; *After OK* then shows the three
    endpoint rules. OK. Expect *Lead's model endpoint* `<model>`, and the live
    rules the three endpoint rules.
29. **The hub proposes a lead's firewall.** In the hub:

    ```sh
    printf '%s' '{"type": "project-firewall", "title": "example.net for t4",
      "project": "t4", "rules": ["action=accept proto=tcp dsthost=example.net dstports=443",
      "action=accept specialtarget=dns", "action=drop"]}' \
      | qrexec-client-vm qmcp-mgmt qmcp.SubmitProposal
    ```

    Expect `"ok": true` and an id P. Refresh, select P on the Proposals tab.
    Expect: *Type* `project-firewall`; *Lead firewall rules* the three lines
    you sent; *Lead's model, now -> after* `<model> -> <model>`; *Lead
    firewall now, as you accepted it* and *Lead firewall now, live* the four
    rules of step 27; *Lead firewall after accepting* the three new ones; red
    text saying accepting it needs the second tick because it changes the lead
    firewall of t4 to 3 rules, to compare the old and new rules; the tick box
    empty and *Accept...* greyed out. Tick it, *Accept...*: the command ends in
    `--yes` and the *Second tick digest*. OK. Expect `proposal P: accepted`; on
    the Qubes tab, `t4`'s *Rules you accepted* and *Rules it has now (live)*
    the three new rules; the light `GREEN`.
30. **Clean up.** Delete `t4` and `t5` (*Delete project...*, OK, each). In
    dom0, `qvm-tags sys-ai-t4 del qmcp-use`, and Refresh: `sys-ai-t4` leaves
    the Gateways tab. Then, in dom0,
    `qvm-remove -f sys-ai-t4` (`qvm-shutdown --wait sys-ai-t4` first if it
    runs), and `qvm-remove -f t1-dump ai-t1h`, the two
    qubes steps 1 to 17 leave behind; skip what a step you did not run never
    made. Expect: `qmcp check` GREEN. The decided proposals stay in the list:
    nothing removes them.

Steps 31 to 37 cover self-hosted model qubes. Start them with `qmcp check`
GREEN. Besides `<template>`, `<gateway>` and `<model>` as above, they need a
TemplateVM outside AI space for the model qube, `<model-template>` (such as
your default template): `qmcp` refuses a model qube whose template the hub
manages, and `<template>` is usually one. Step 34 needs the hub's terminal, as
steps 18 to 21 do. The names `ai-hub-llm`, `t6`, `t7`, `t8`, `ai-t6-lead`,
`ai-t7-lead` and `ai-t8-lead` must not exist yet, and three slots must be
free; their quotas are 1 GiB each, which must fit under *Pool cap (all of AI
space)* with the others. Each project's slot is shown in the tree beside its
label (`p03 t6`); below, `pT6`, `pT7` and `pT8` stand for the slots of `t6`,
`t7` and `t8`. A model qube serves projects; the window lists it once, under
*Model qubes*, and each project it serves points to it.

31. **A qube to serve a model.** Make the qube the hub would have set up, in
    p00 and on a network:
    in dom0, `qvm-create --class AppVM --template <model-template> --label gray ai-hub-llm`,
    `qvm-prefs ai-hub-llm netvm <gateway>` and
    `qvm-tags ai-hub-llm add qmcp-adopt`. Press Refresh, *Add a qube to
    AI space...*, choose `ai-hub-llm`, tick *managed*, OK; then select it,
    *Move...*, choose p00, OK. Expect `ai-hub-llm` under p00, *Role*
    `hub's qube`, *Network* `<gateway>`.
32. **A project whose model is a qube.** *New project...*: *Label* `t6`; *The
    lead is* a fresh qube from a template, *Made from* `<template>`; under
    *Worker networks* tick `none`; *Workers' disk quota* `1G`. Under *The lead's
    model*, choose *a self-hosted model qube: the lead then has no network*.
    Expect *Lead network* to change to `none` and grey out, and *Lead's model
    endpoint* to grey out; OK greyed out, saying
    `choose the model qube, or a remote endpoint`; and *The lead's network*
    reading `The lead will have no network: a lead whose model is a qube has
    none. Choose its model qube.` Open *Model qube*: it lists the qubes `qmcp`
    would take as a model qube, each saying where it is, and only qubes in AI
    space (one of yours outside it would have to be guarded first). Expect
    `ai-hub-llm (managed; in p00; on <gateway>)`. Choose it. Expect: *The
    model qube* reading
    `ai-hub-llm leaves p00, loses its network (<gateway>), is guarded (the hub
    can no longer operate it) and is killed if it runs; then it is recorded and
    wears the project's model badge, and the lead reaches it on port 11434.`; *The
    lead's network* reading `... It reaches ai-hub-llm on port 11434, and needs
    no firewall.`; no red line (the lead is new, and the qube serves no other
    project); and the command `/usr/bin/qmcp project
    create t6 --lead-template <template> --lead-netvm none --model-qube
    ai-hub-llm --network none --quota 1G`. Choose *a remote endpoint* once:
    *Lead network* comes back on, at its first entry, *not set*; then choose
    the model qube again. OK. Expect a report ending
    `pT6: model qube ai-hub-llm; the lead reaches it on port 11434`, after
    `ai-hub-llm is out of p00`, `ai-hub-llm lost its network (<gateway>)` and
    `ai-hub-llm is guarded`. In the tree: the project `t6` with its lead
    `ai-t6-lead`, and under it a row `ai-hub-llm` whose *Role* reads
    `model qube (see Model qubes)`; a group *Model qubes* holding `ai-hub-llm`,
    *Role* `model qube of pT6`. Select that row. Expect *Serves*
    `pT6 t6: its lead reaches it over qubes.ConnectTCP on port 11434`,
    *Maintenance* starting `guarded: the hub cannot operate it`, *Network*
    `-`; *Manage...* and *Revoke...* on, *Move...* and *Guard...* greyed
    out. The light stays `GREEN`; the Check tab's *model qubes* PASS. In a
    dom0 terminal, `qvm-prefs ai-t6-lead netvm` prints nothing: the lead has
    no network.
33. **A lead with a network gets a shared model qube.** First a project like
    step 26's: *New project...*, *Label* `t7`, the lead a fresh qube from
    `<template>`, *Lead network* `<gateway>`, *The lead's model* left at *a
    remote endpoint*, *Lead's model endpoint* `<model>`, worker network
    `none`, quota `1G`, OK. Select `t7`, press *Set model qube...*. Expect the
    form to say what OK does, in order, ending `The project's model now: the
    endpoint <model>.`; *Model qube* with nothing chosen and OK greyed out,
    saying `choose the model qube, or none`; and no `none` among the choices,
    since `t7` has no model qube to take away. Choose
    `ai-hub-llm (guarded; serves pT6)`. Expect two red paragraphs:
    `ai-t7-lead loses its network (<gateway>): a lead whose model is a qube has
    none, and going back to a remote model takes a new lead.`, and
    `WARNING: ai-hub-llm also serves pT6: a model qube that serves several
    projects is a path between them: Ollama's API has no login ...`, ending
    `... It is safe only behind an API filter that lets inference calls through
    and nothing else; qmcp ships none`. *What OK does* reads `ai-hub-llm is
    recorded and wears qmcp-model-pT7, and the lead reaches it on port 11434.`,
    and the command `/usr/bin/qmcp project firewall t7
    --model-qube ai-hub-llm`. OK. Expect a report holding
    `pT7: ai-t7-lead lost its network (<gateway>): a lead whose model is a
    qube has none` and the same WARNING line. Select `ai-hub-llm`: *Role*
    `model qube of pT6 and pT7, shared`, and a *Shared* line holding the
    warning word for word. Select `t7`: *Lead's model endpoint* `-`, *Lead's
    model qube* `ai-hub-llm`, *Its model qube is shared* `ai-hub-llm also serves
    pT6: ...`. Press *Set lead rules...*, keep the rules shown, OK: expect a
    report in which the command refuses, `the model of t7 is the qube
    ai-hub-llm, and its lead has no network, so it has no firewall to set or
    accept`. The light stays `GREEN`.
34. **The hub proposes a project with a model qube.** In the hub:

    ```sh
    printf '%s' '{"type": "project-create", "title": "a sealed project",
      "label": "t8", "lead": {"from": "template", "qube": "<template>"},
      "networks": ["none"], "quota": 1073741824, "model_qube": "ai-hub-llm"}' \
      | qrexec-client-vm qmcp-mgmt qmcp.SubmitProposal
    ```

    Expect `"ok": true` and an id M. Refresh, select M on the Proposals tab.
    Expect *Lead's model qube* `ai-hub-llm`; *Equivalent command* `qmcp project
    create t8 --lead-template <template> --network none --quota 1G
    --model-qube ai-hub-llm`; and red text saying accepting it needs the
    second tick, for two reasons: `- makes ai-hub-llm the model qube of t8:
    qmcp-mgmt takes it out of p00, removes its network, guards it and kills it if it
    runs (unless it is already a guarded model qube), and the lead has no
    network`, and `- ai-hub-llm already serves pT6, pT7:` followed by
    the same warning as in step 33. The tick box is empty and *Accept...*
    greyed out. Tick it, *Accept...*: the command ends in `--yes` and the
    *Second tick digest*, and the form repeats the red text. OK. Expect a
    report ending `proposal M: accepted`, after `pT8: model qube ai-hub-llm;
    the lead reaches it on port 11434` and a WARNING line naming pT6 and pT7.
    On the Qubes tab, `t8` with its lead `ai-t8-lead`, and `ai-hub-llm`
    reading `model qube of pT6, pT7 and pT8, shared`.
35. **A model qube given a network outside qmcp.** In dom0:
    `qvm-prefs ai-hub-llm netvm <gateway>`, then Refresh. Expect the light
    `FAILED`, and the Check tab's *model qubes* FAIL
    `ai-hub-llm has a network (<gateway>): its leads reach that network
    through it`. In the tree, *Model qubes* is gone and `ai-hub-llm` is under
    *Needs attention*, *Role* `needs attention: model qube with a network`;
    selected, its *Why* reads `a model qube with a network: the leads it
    serves reach that network through it, around the firewalls you accepted
    for them`, and only *New project...* and *Add a qube to AI space...* are
    on. Each of `t6`, `t7` and `t8` points to it with
    `model qube (see Needs attention)`. Then `qvm-prefs ai-hub-llm netvm ''`
    and Refresh: the light `GREEN` again, and `ai-hub-llm` back under *Model
    qubes*. Now its lead: `qvm-prefs ai-t6-lead netvm <gateway>`, Refresh.
    Expect the light `FAILED`, the Check tab's *model-qube leads* FAIL
    `t6: ai-t6-lead is on <gateway>, though its model is the qube ai-hub-llm:
    clear its network (qvm-prefs LEAD netvm ''), or give the project a remote
    model with a new lead`, and `ai-t6-lead` under *Needs attention*, *Role*
    `needs attention: lead with a network, model a qube`, while `t6` shows
    `lead (see Needs attention)`. Select `t6`, *Set model qube...*, choose
    `ai-hub-llm (guarded; pT6's model qube now; serves pT7, pT8)`. Expect a
    red line `ai-t6-lead loses its network (<gateway>): a lead whose model is
    a qube has none, ...`, followed by the WARNING paragraph (it serves pT7
    and pT8 too). OK. Expect a report holding `ai-t6-lead lost its network
    (<gateway>)`, `ai-t6-lead` back under `t6`, and the light `GREEN`.
36. **Its maintenance window.** Select `ai-hub-llm`, *Manage...*. The form
    reads `ai-hub-llm becomes managed: the hub may run commands in it as root
    and change it. It stays the model qube of pT6, pT7 and pT8, and their leads
    still reach it on port 11434: this opens its maintenance window, and qmcp
    check warns until you guard it again.` OK. Expect a report
    `ai-hub-llm: managed; it is still the model qube of pT6, pT7, pT8: while it
    is managed the hub may operate it (qmcp guard ai-hub-llm when its changes
    are done, which kills it if it runs)`; its *Role* `model qube of pT6, pT7
    and pT8, shared, not guarded`, still under *Model qubes*; *Maintenance* starting
    `not guarded: the hub may operate it`; *Guard...* and *Revoke...* on,
    *Manage...* greyed out; the Check tab's *model qubes* WARN
    `ai-hub-llm is not guarded: ...`, and the light still `GREEN` (a warning
    is not a failure). Press *Revoke...* and read it: the form adds `It is the
    model qube of pT6, pT7 and pT8: revoking takes its model badges too, ...`;
    Cancel. Press *Guard...*: the form reads `ai-hub-llm becomes guarded: it
    is listed and referenced, never operated. It stays the model qube of pT6,
    pT7 and pT8; its maintenance window closes: if it runs, it is killed, and
    what the hub had running in it is stopped. Its files stay: what the hub left in
    /home, /usr/local or /rw (anywhere, in a StandaloneVM), and whatever is set
    to start from there runs at its next start.` OK. Expect a report
    `ai-hub-llm: guarded`; if it was running, followed by `; killed: what the
    hub had running in it while it was managed is stopped (...)`, and
    `qvm-ls ai-hub-llm` in a dom0 terminal shows it Halted. Expect the *Role*
    without `not guarded`, and the WARN gone.
37. **Take it away, and clean up.** Select `t7`, *Set model qube...*. Expect
    `ai-hub-llm (guarded; pT7's model qube now; serves pT6, pT8)` among the
    choices, and last `none: take ai-hub-llm away; the lead reaches no model`.
    Choose that: no red line, *What OK does* `ai-hub-llm loses qmcp-model-pT7
    and stops serving the project; it stays as it is otherwise. The lead
    reaches no model.`, and the command ending `project firewall t7
    --model-qube none`. OK. Expect a report `pT7: ai-hub-llm is no longer its
    model qube` and `pT7: the record names no model qube`; `t7` no longer
    points to it. Delete `t6` (*Delete project...*): the plan before OK ends
    `its model qube ai-hub-llm is kept and loses pT6's badge.`; OK. Delete `t8`
    and `t7` the same way. Expect `ai-hub-llm` under *Other guarded*, *Role*
    `guarded`. *Revoke...* it, OK; then `qvm-remove -f ai-hub-llm`
    (`qvm-shutdown --wait ai-hub-llm` first if it runs). Expect: `qmcp check`
    GREEN.

### Restored qubes, templates and the settings

Steps 38 to 46 cover the restore check, templates and the settings. Run
them with `qmcp check` GREEN. Besides `<template>` and `<gateway>` as
above, they need `<outside-template>`, a TemplateVM of yours outside AI
space given `qvm-tags <outside-template> add qmcp-use` in dom0 (step 44
expects the window never to offer it: `qmcp-use` enrolls routers only). The names `ai-t10`, `ai-t10c`, `ai-t10r`, `ai-t10a`, `ai-t10b` and
`ai-t10x` must not exist yet, and slot `p15` must hold no project: the Qubes
tab lists the projects with their slots.

A qube is held for review when it carries qmcp badges and its `qmcp-id`
feature is not its own UUID. `qvm-clone` copies both the badges and the
feature to a new UUID, as a backup restore does, so a clone stands in for a
qube back from a backup. Each Refresh runs `qmcp-mgmt`'s pass, which holds
such a qube, first; its timer does the same every 15 seconds.

38. **A copy made by hand is held.** Make a qube to copy:
    in dom0, `qvm-create --class AppVM --template <template> --label gray ai-t10`,
    `qvm-prefs ai-t10 netvm ''` and `qvm-tags ai-t10 add qmcp-adopt`. Press
    Refresh, *Add a qube to AI space...*,
    choose `ai-t10`, tick *managed*, OK. Then in dom0
    `qvm-clone ai-t10 ai-t10c`, and press Refresh. Expect a desktop
    notification `qubes-mcp is holding ai-t10c for your review: it came back
    from a backup, or was copied by hand. Open the qubes-mcp window.` (from
    this refresh or from the timer, whichever held it first). On the Qubes
    tab, `ai-t10c` under *Needs attention*, *Role* `needs attention: held for
    review`; `ai-t10` stays under the hub's "no slot". Select `ai-t10c`: *Why*
    starts `held for your review: it came back from a backup or was copied by
    hand`, *Held for review* `yes: the rulebook refuses every call into it and
    out of it until you accept or reject it`, *Its qmcp-id label* starts
    `another qube's UUID`, *Badges it came back with* `["ai-managed"]`, *Its
    badges make it* `managed`, *Agrees with the records* `yes, as the records
    are now`. Of the qube buttons only *Accept restored...* and *Reject
    restored...* are on (with *New project...* and *Add a qube to AI
    space...*). The Check tab lists `WARN` `restored qubes` `held for your
    review: ai-t10c (...)`, the light stays `GREEN`, and *Accept all held...*
    above the list is on. In dom0, `qvm-tags ai-t10c` lists `qmcp-quarantine`.
39. **Accept it.** Select `ai-t10c`, *Accept restored...*. Expect the form to
    say it keeps the badges it came back with `(ai-managed), which make it
    managed`, no red line, and the command
    `/usr/bin/qmcp restored accept ai-t10c`. OK. Expect
    a report `ai-t10c: accepted; its badges stay as they came back`;
    `ai-t10c` under the hub's "no slot"; the Check tab's *restored qubes*
    `PASS`, and *Accept all held...* greyed out. In dom0,
    `qvm-features ai-t10c qmcp-id` prints what `qvm-prefs ai-t10c uuid` does.
40. **Reject a copy, in red first.** `qvm-clone ai-t10 ai-t10r`, Refresh.
    Select `ai-t10r`, *Reject restored...*. Expect the red line `Every qmcp
    badge but qmcp-guarded comes off ai-t10r: ai-managed. It is out of AI
    space and every project afterwards, and keeps qmcp-guarded.` and the command `.../qmcp restored reject ai-t10r`.
    OK. Expect a report starting `ai-t10r: taken out of AI space`, `ai-t10r`
    gone from the tree, and `qvm-ls ai-t10r` still listing it.
41. **Accept every held qube.** `qvm-clone ai-t10 ai-t10a`, then
    `qvm-clone ai-t10 ai-t10b`, Refresh. On the Check tab, *Accept all
    held...*. Expect the form to say it accepts exactly the qubes listed, by
    name, and that a qube held
    after the window last read is not in the list and stays held; then, under
    `Held now, as this window last read it:`, the lines
    `- ai-t10a: managed (ai-managed)` and `- ai-t10b: managed (ai-managed)`;
    no red line; and the command `.../qmcp restored accept ai-t10a ai-t10b`
    (never `--all`). OK. Expect
    a report with an `accepted` line for each, and *Needs attention* without
    them.
42. **Badges the records do not back, in red.** `qvm-clone ai-t10 ai-t10x`,
    then `qvm-tags ai-t10x add qmcp-lead` and `qvm-tags ai-t10x add
    qmcp-lead-p15`, and Refresh. Select
    `ai-t10x` (under *Needs attention*, held): *Its badges make it* `lead of
    p15`, *Agrees with the records* starts `NO`, *Where they disagree*
    `p15's record names no such project as lead`. *Accept restored...*:
    expect the red paragraph `Its badges disagree with the project records as
    they are now: p15's record names no such project as lead. Accepted, it
    acts on them, and qmcp check fails until the badges or the records
    change.` Cancel. On the Check tab, *Accept all held...*: expect the same
    reason in red, after `Accepted, these keep badges the project records do
    not back, and qmcp check fails on them:`. Cancel. Select `ai-t10x`,
    *Reject restored...*, OK: expect `qvm-tags ai-t10x` to list neither
    `qmcp-lead` nor `qmcp-quarantine`.
43. **Nothing to prepare.** Select `<template>` under *Templates*. Expect
    neither *Install packages...* nor *Prepare...*; on the Check tab, only
    *Accept all held...*, and no *in-qube services* item.
44. **A template tagged `qmcp-use` is never offered.** *New project...*:
    expect *Made from* (a fresh lead from a template) and *More approved
    templates* to list templates in AI space only, `<template>` among them
    and `<outside-template>` not. Cancel.
45. **Edit the settings.** On the Settings tab, *Edit settings...*. Expect
    *Pool cap* and *Private-volume cap* filled with the values the tab shows
    (as `1000G`, say), *In use* the disk AI space uses, *Birth egress*
    `unchanged: ` and what the tab shows (`not set` when it is empty), and OK
    greyed out with `nothing changed`. Type `1G` as the pool cap: OK greyed
    out, `a pool cap of 1073741824 bytes is below the N AI space already
    uses`. Put the pool cap back as it was. Raise *Private-volume cap* by one
    (`21G` for `20G`): the command `.../qmcp settings set --private-cap 21G`,
    and nothing else. OK. Expect a report `private-cap: 22548578304` and the
    tab's *Private-volume cap (one qube)* `21.0 GiB`. Open the form again,
    choose `<gateway>` under *Birth egress*, OK: the tab's *Birth egress*
    `<gateway>`. Put both back: the private cap as it was, and *Birth
    egress* as it was (`none: not set` when it read `-`).
46. **Clean up.** In dom0, `qvm-remove -f ai-t10 ai-t10c ai-t10r ai-t10a
    ai-t10b ai-t10x` (`qvm-shutdown --wait` first for any that runs).
    Refresh. Expect
    none of them in the tree, and `qmcp check` GREEN.
47. **A standalone lead.** *New project...*: *Label* `t11`, *The lead is* a
    fresh qube from a template, *Made from* `<template>`, tick *Standalone
    lead*, *Lead network* `none`, tick `none` under *Worker networks*, and
    `1G` as *Workers' disk quota*. Expect the command
    `/usr/bin/qmcp project create t11 --lead-template
    <template> --lead-class standalone --lead-netvm none --network none
    --quota 1G`. Choose *a clone of one of the hub's AppVMs or standalones*:
    expect *Standalone lead* unticked and greyed out. Choose the template
    again, tick *Standalone lead*, OK. Expect a report `p0N: lead ai-t11-lead
    (created)`, and in the lead's details pane *Class* `StandaloneVM`. Select
    the project, *Delete project...*, OK; expect `p0N: free` and `qmcp check`
    GREEN.

### The hub's proposals about one qube

Steps 48 to 51 cover the two proposals about one qube: manage a qube, revoke
one. Run them with `qmcp check` GREEN. They need
`<base-template>`, a TemplateVM outside AI space. Steps 48 to 50 play the
hub's part as well, from a terminal in the hub, as in step 18. The names
`ai-t12` and `ai-t12-gone` must not exist yet.

48. **The hub proposes managing a qube.** In dom0,
    `qvm-create --class AppVM --template <base-template> --label gray ai-t12`,
    `qvm-prefs ai-t12 netvm ''` and `qvm-tags ai-t12 add qmcp-adopt` (a
    manage acts only on a qube `qmcp-mgmt` can see), and Refresh. In the
    hub:

    ```sh
    printf '%s' '{"type": "qube-manage", "title": "adopt ai-t12", "qube": "ai-t12"}' \
      | qrexec-client-vm qmcp-mgmt qmcp.SubmitProposal
    ```

    Refresh, select it. Expect *Qube to manage* `ai-t12`, *Equivalent command* `qmcp manage ai-t12`, and in red
    `MANAGES ai-t12: the hub may then run commands in it as root, copy files
    out of it, write its firewall rules, clone it and remove it, with no time
    limit` and `brings ai-t12 into AI space: today the hub cannot see it`.
    Tick the box, *Accept...*, OK. Expect a report `ai-t12: managed`, then
    `proposal N: accepted`, and `ai-t12` under the hub's "no slot".
49. **The hub proposes revoking it.** `qvm-start ai-t12`. In the hub:

    ```sh
    printf '%s' '{"type": "qube-revoke", "title": "done with ai-t12", "qube": "ai-t12",
      "shutdown": false}' | qrexec-client-vm qmcp-mgmt qmcp.SubmitProposal
    ```

    Refresh, select it. Expect *Qube to revoke* `ai-t12`, *Shut down* `no: it
    keeps running (--no-shutdown)`, and *Plan* `the hub could run commands in
    ai-t12, so a hub's proposal to revoke it kills it, so accepting it
    will fail and change nothing`: `ai-t12` is managed, and the hub's
    processes in it would run on outside AI space. *Reject...*, OK. Send it
    again without `"shutdown": false`. Expect *Shut down* `yes: the command
    kills it if it runs`, *Equivalent command* `qmcp revoke ai-t12`, and
    in red `REVOKES ai-t12: it is guarded first and keeps qmcp-guarded, every
    other qmcp badge comes off, so it leaves AI space and any slot it is in; after that the hub reaches it only through your
    dialogs, and what it left on its disk stays; it is killed if it runs, and
    what the hub had running in it is stopped`. Tick the box, *Accept...*, OK.
    Expect `ai-t12: revoked, killed: what the hub had running in it was
    stopped; what it wrote to disk stays` (only `ai-t12: revoked` if it was halted),
    then `proposal N: accepted`; `ai-t12` gone from the tree, and `qvm-ls
    ai-t12` listing it Halted.
50. **A qube that is not there.** In the hub, send step 49's request again
    with `ai-t12-gone` as the qube. Expect `"ok": true`: the hub's request is
    checked for its shape only. Refresh, select it. Expect *Plan* `there is no
    qube ai-t12-gone now: accepting it will fail`, and the red text all the
    same: these proposals always need the second tick. *Reject...*, OK.
    Expect `proposal N: rejected`.
51. **Clean up.** In dom0, `qvm-remove -f ai-t12` (step 49 shut
    `ai-t12` down). Refresh. Expect it gone from the tree, and `qmcp check` GREEN.

### Re-entering a project

Steps 52 and 53 cover the project form's fourth way to make the lead. Run
them with `qmcp check` GREEN and one slot free, with 1 GiB of room under
*Pool cap (all of AI space)*. Besides `<template>` as above, they need the
names `t13` and `ai-t13-lead` not to exist yet.

52. **A project to re-enter.** *New project...*: *Label* `t13`, *The lead
    is* a fresh qube from a template, *Made from* `<template>`, *Lead
    network* `none`, tick `none` under *Worker networks*, *Workers' disk
    quota* `1G`. Expect the command `/usr/bin/qmcp project create t13
    --lead-template <template> --lead-netvm none --network none --quota 1G`.
    OK. Expect project `t13` with its lead `ai-t13-lead`.
53. **A lead that already wears its slot's badges.** Take `t13`'s record away
    while its lead keeps its badges, as a migration from 1.x leaves a
    project. In dom0, `qvm-shutdown --wait ai-t13-lead`; in `qmcp-mgmt`, with
    `pT13` the slot the tree shows beside `t13`:
    `python3 -c 'import json; p="/etc/qmcp/projects.json"; d=json.load(open(p)); d["slots"].pop("pT13"); open(p, "w").write(json.dumps(d))'`.
    Press Refresh: `t13` is gone from the tree. *New project...*. Expect *The
    lead is* to offer, last, *a lead that already wears its slot's badges,
    with no record (a 1.x project after the migration): its members come back
    as they are*. Choose it: *Made from* lists `ai-t13-lead`, and *Lead name*
    greys out. Type `t13` into *Label*, tick `none` under *Worker networks*,
    `1G` as *Workers' disk quota*. Expect the command `/usr/bin/qmcp project
    create t13 --lead-existing ai-t13-lead --network none --quota 1G`. OK.
    Expect a report naming `lead ai-t13-lead (re-entered)`, and `t13` back in
    the tree with its lead. Then *Delete project...*, OK. Expect `qmcp check`
    GREEN.
