"""qmcp.gui — the operator's window in qmcp-mgmt, started as `qmcp-gui`.

It runs the `qmcp` command and nothing else (see `qmcp.guimodel`): every read
and every change as qmcp-mgmt's one user, a change shown first in the form
that makes it and again in the report after it. It never runs as root.
A proposal from the hub is read with `qmcp proposal show` when it is
selected, and accepted with the fingerprint that show gave; a project's lead
firewall is read with `qmcp project firewall NAME --json` when the project or
its lead is selected, and the forms that change it show its rules now and
after, side by side. A lead's model is a remote endpoint or a self-hosted
model qube; a form that takes a lead's network away for one says so in red
before OK, and so does one that shares a model qube between projects. Every
refresh runs the restore check first (`qmcp gate --json`), and the tree marks
a qube that wears the blocking badge. A qube back from a backup or a
copy is under Needs attention, held, with its row of `qmcp restored list`,
until it is accepted or rejected (one at a time from its row, or all of them
from the Check tab); the Settings tab changes
the caps, birth egress and the audit log's keep-days. The Gateways tab lists
the enrolled gateways, which are enrolled by a tag set in dom0, not here.

Every text a widget shows is set by one of the helpers between the two rules
below, and they accept only `guimodel.Shown`, which only `esc()`,
`esc_lines()` and `esc_items()` make (`audit_detail()` joins their output).
`tests/test_gui.py` fails if any other line sets widget text from a value, or
if a markup API appears anywhere in this file.
"""
from __future__ import annotations

import os
import shlex
import sys
import time

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
from gi.repository import Gdk, Gio, GLib, Gtk, Pango  # noqa: E402

from qmcp import guimodel as gm, names  # noqa: E402
from qmcp.guimodel import esc, esc_lines  # noqa: E402

CSS = b"""
.qmcp-light { font-weight: bold; }
.qmcp-GREEN { color: #2e7d32; }
.qmcp-FAILED { color: #c62828; }
.qmcp-INCOMPLETE { color: #ef6c00; }
.qmcp-UNKNOWN { color: #757575; }
.qmcp-note { color: #ef6c00; }
"""
LIGHTS = ("GREEN", "FAILED", "INCOMPLETE", "UNKNOWN")
#: A form's heading over the command OK runs, and over why OK is off.
RUNS, OK_OFF = "Runs:", "OK is off:"


# ======================================================================= text helpers
# The only functions that put text on a widget. Each refuses anything that
# has not been through esc() or esc_lines().

def _need(text) -> gm.Shown:
    if not isinstance(text, gm.Shown):
        raise TypeError("widget text must come from esc() or esc_lines()")
    return text


def _label(text, *, wrap=False, selectable=False, xalign=0.0) -> Gtk.Label:
    label = Gtk.Label(label=_need(text), xalign=xalign)
    if wrap:
        label.set_line_wrap(True)
        label.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    label.set_selectable(selectable)
    return label


def _set(widget, text) -> None:
    """A label's or an entry's text."""
    widget.set_text(_need(text))


def _set_lines(view, text) -> None:
    view.get_buffer().set_text(_need(text))


def _title(window, text) -> None:
    window.set_title(_need(text))


def _level(fraction) -> Gtk.LevelBar:
    """A bar filled to `fraction`, a number from 0 to 1: no text reaches it."""
    if isinstance(fraction, bool) or not isinstance(fraction, (int, float)) \
            or not 0 <= fraction <= 1:
        raise TypeError("a level is a number from 0 to 1")
    bar = Gtk.LevelBar()
    bar.set_value(float(fraction))
    bar.set_size_request(160, -1)
    return bar


def _named(widget, text) -> None:
    """The name assistive technology reads."""
    widget.get_accessible().set_name(_need(text))


def _button(text, on_click=None) -> Gtk.Button:
    button = Gtk.Button(label=_need(text))
    if on_click is not None:
        button.connect("clicked", on_click)
    return button


def _add_button(dialog, text, response) -> Gtk.Widget:
    """A dialog button without a mnemonic: `Gtk.Dialog.add_button` turns
    use-underline on, which would eat the underscore in a name."""
    button = Gtk.Button(label=_need(text))
    dialog.add_action_widget(button, response)
    return button


def _placeholder(entry, text) -> None:
    entry.set_placeholder_text(_need(text))


def _check(text) -> Gtk.CheckButton:
    return Gtk.CheckButton(label=_need(text))


def _radio(group, text) -> Gtk.RadioButton:
    return Gtk.RadioButton.new_with_label_from_widget(group, _need(text))


def _fill(combo, choices) -> None:
    """(id, text) pairs into a ComboBoxText; the id is what the command gets."""
    combo.remove_all()
    for ident, text in choices:
        combo.append(ident, _need(text))


def _column(view, heading, index, *, expand=False, wrap=0, clip=False) -> None:
    """A text column at its natural width. Only the one long column of a list
    expands, and wraps or clips: a clipped short column hides the very word
    (a role, a check, a service) the list is read for."""
    cell = Gtk.CellRendererText()
    if wrap:
        cell.set_property("wrap-width", wrap)
        cell.set_property("wrap-mode", Pango.WrapMode.WORD_CHAR)
    elif clip:
        cell.set_property("ellipsize", Pango.EllipsizeMode.END)
    column = Gtk.TreeViewColumn(title=_need(heading), cell_renderer=cell, text=index)
    column.set_resizable(True)
    column.set_expand(expand)
    view.append_column(column)


def _tree_append(store, parent, key, cells):
    for cell in cells:
        _need(cell)
    return store.append(parent, [key, *cells])


def _list_append(store, key, cells):
    for cell in cells:
        _need(cell)
    return store.append([key, *cells])

# ======================================================================= end of text helpers


def _clear(container) -> None:
    for child in container.get_children():
        container.remove(child)
        child.destroy()


def _scrolled(child, min_height=0) -> Gtk.ScrolledWindow:
    sw = Gtk.ScrolledWindow()
    sw.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
    if min_height:
        sw.set_min_content_height(min_height)
    sw.add(child)
    return sw


def _screen_room(widget, reserve: int) -> int:
    """The height a scrolled part may take on the monitor `widget` is on (the
    first one before it is shown), less `reserve` for what stays outside it:
    title bar, buttons, the command line. Never less than 160."""
    display = Gdk.Display.get_default()
    monitor = None
    if display is not None:
        window = widget.get_window() if widget is not None else None
        monitor = display.get_monitor_at_window(window) if window is not None else None
        if monitor is None:
            monitor = display.get_primary_monitor() or (
                display.get_monitor(0) if display.get_n_monitors() else None)
    height = monitor.get_workarea().height if monitor is not None else 768
    return max(160, height - reserve)


def _bounded(child, max_height: int) -> Gtk.ScrolledWindow:
    """`child` at its natural height up to `max_height`, scrolled beyond it:
    a long text never pushes what follows it off the screen."""
    sw = Gtk.ScrolledWindow()
    sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    sw.set_propagate_natural_height(True)
    sw.set_max_content_height(max_height)
    sw.add(child)
    return sw


def _text_view() -> Gtk.TextView:
    view = Gtk.TextView(editable=False, cursor_visible=False, monospace=True)
    view.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
    return view


#: A read that takes longer is killed and reported; changes have no limit,
#: since a create may legitimately take minutes.
READ_TIMEOUT_S = 120


#: The status bar after a failed read, first, as the bar cuts a long line: only
#: what takes authority away stays on (its commands decide for themselves).
#: Named from `guimodel.LOWERING`, so the sentence cannot leave one out.
_LOWERING_NAMES = {"revoke": "Revoke (without Remove)", "guard": "Guard",
                   "reject_restored": "Reject restored"}
STATUS_OFF = ("Only " + ", ".join(_LOWERING_NAMES[k] for k in ("revoke", "guard"))
              + " and " + _LOWERING_NAMES["reject_restored"]
              + " are on until a refresh reads everything.")
assert set(_LOWERING_NAMES) == set(gm.LOWERING), "STATUS_OFF must name every LOWERING action"
#: What closing the window while a change runs means, asked before it closes.
CLOSE_NOTE = ("Closing the window does not stop it: it runs to its end, and its report is not "
              "shown. If it changes something, the audit log records how it ended (Audit tab, or "
              "qmcp audit tail).")


class Runner:
    """Runs one command without blocking the window, then calls `done(Result)`.
    stdin is /dev/null, so nothing it runs can prompt. At
    `timeout` the command is killed, unless `kill` is False: then the window
    stops waiting (`done` gets status 124) and the command runs on to its end,
    unseen."""

    def run(self, argv, done, timeout=None, kill=True) -> None:
        argv = list(argv)
        try:
            proc = Gio.Subprocess.new(argv, Gio.SubprocessFlags.STDOUT_PIPE
                                      | Gio.SubprocessFlags.STDERR_PIPE)
        except GLib.Error as e:
            message = e.message

            def failed():
                done(gm.Result(argv, 127, "", f"cannot start: {message}"))
                return False
            GLib.idle_add(failed)
            return

        expired = []

        def expire():
            expired.append(True)
            if kill:
                proc.force_exit()
            else:
                done(gm.Result(argv, 124, "", f"no answer after {timeout} s; it was left to run "
                                              f"to its end"))
            return False
        timer = GLib.timeout_add_seconds(timeout, expire) if timeout else None

        def finished(p, res):
            if timer is not None and not expired:
                GLib.source_remove(timer)
            if expired and not kill:
                return                  # answered at the timeout already
            try:
                _, out, err = p.communicate_finish(res)
                rc = p.get_exit_status() if p.get_if_exited() else 128 + p.get_term_sig()
            except GLib.Error as e:
                done(gm.Result(argv, 1, "", f"failed: {e.message}"))
                return

            def text(buf):
                return "" if buf is None else bytes(buf.get_data()).decode("utf-8", "replace")
            err_text = text(err) + (f"\ntimed out after {timeout} s" if expired else "")
            done(gm.Result(argv, rc, text(out), err_text))
        proc.communicate_async(None, None, finished)


# ======================================================================= forms

class Form(Gtk.Dialog):
    """One command, built by a guimodel builder from the fields, and shown
    under them before anything runs. OK stays off while the builder refuses."""

    def __init__(self, parent, title, ok_label, intro=None):
        super().__init__(transient_for=parent, modal=True, destroy_with_parent=True)
        self._ready = False          # signals fire while the fields are being built
        _title(self, esc(title))
        self.set_default_size(620, -1)
        _add_button(self, esc("Cancel"), Gtk.ResponseType.CANCEL)
        self.ok = _add_button(self, esc(ok_label), Gtk.ResponseType.OK)
        box = self.get_content_area()
        box.set_spacing(8)
        for side in ("start", "end", "top", "bottom"):
            getattr(box, f"set_margin_{side}")(12)
        # The intro, the fields and the red text scroll, within the screen; the
        # command line and the buttons below them stay in view, whatever the
        # length of the text (a shared model qube's warning is long).
        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.body = _bounded(body, _screen_room(parent, 260))
        box.pack_start(self.body, True, True, 0)
        self._fitting = False
        self.body.connect("size-allocate", self._fit_later)
        self.intro = None
        if intro is not None:
            self.intro = _label(intro if isinstance(intro, gm.Shown) else esc(intro),
                                wrap=True, selectable=True)
            body.pack_start(self.intro, False, False, 0)
        self.grid = Gtk.Grid(column_spacing=12, row_spacing=6)
        body.pack_start(self.grid, False, False, 0)
        self.rows = 0
        # What OK destroys, in red, before it runs.
        self.warning = _label(esc(""), wrap=True)
        self.warning.get_style_context().add_class("qmcp-FAILED")
        _named(self.warning, esc("warning"))
        body.pack_start(self.warning, False, False, 0)
        # One line under one heading: the command OK runs, or why OK is off, in
        # orange, so a reason is never taken for the command. show_all() leaves
        # the two alone; _line() shows one.
        self.runs = _label(esc(RUNS))
        box.pack_start(self.runs, False, False, 0)
        self.preview = _label(esc(""), wrap=True, selectable=True)
        _named(self.preview, esc("command preview"))
        box.pack_start(self.preview, False, False, 0)
        self.error = _label(esc(""), wrap=True)
        self.error.get_style_context().add_class("qmcp-note")
        _named(self.error, esc("form problem"))
        box.pack_start(self.error, False, False, 0)
        for line in (self.preview, self.error):
            line.set_no_show_all(True)

    def _fit_later(self, *_):
        if not self._fitting:
            self._fitting = True
            GLib.idle_add(self._fit)

    def _fit(self):
        """The scrolled part as tall as what it holds, up to the screen's room.
        Without this a form opened shorter than its text (measured on Qubes
        4.3.1): GTK sizes a dialog for another width than it gets, and grows it
        only to its minimum when a refusal gets longer, so a line was cut in
        half and a red paragraph sat below the fold. Runs after each layout,
        never inside one."""
        self._fitting = False
        child, width = self.body.get_child(), self.body.get_allocated_width()
        if child is None or width <= 1:
            return False
        want = min(child.get_preferred_height_for_width(width)[1],
                   self.body.get_max_content_height())
        if want != self.body.get_min_content_height():
            self.body.set_min_content_height(want)
        return False

    def row(self, heading, widget):
        self.grid.attach(_label(esc(heading)), 0, self.rows, 1, 1)
        self.grid.attach(widget, 1, self.rows, 1, 1)
        widget.set_hexpand(True)
        self.rows += 1
        if not isinstance(widget, (Gtk.Box, Gtk.Grid)):
            _named(widget, esc(heading))
        return widget

    def entry(self, heading, placeholder=None, text=None) -> Gtk.Entry:
        e = Gtk.Entry()
        if placeholder is not None:
            _placeholder(e, esc(placeholder))
        if text is not None:
            _set(e, esc(text))
        e.connect("changed", self.update)
        return self.row(heading, e)

    def combo(self, heading, choices, active=None, preselect=True) -> Gtk.ComboBoxText:
        c = Gtk.ComboBoxText()
        _fill(c, choices)
        if active is not None:
            c.set_active_id(active)
        elif choices and preselect:
            c.set_active(0)
        c.connect("changed", self.update)
        return self.row(heading, c)

    def wide(self, widget):
        """A widget across both columns, under the fields so far."""
        self.grid.attach(widget, 0, self.rows, 2, 1)
        widget.set_hexpand(True)
        self.rows += 1
        return widget

    def checks(self, heading, names, ticked=(), texts=None) -> dict:
        """A tick box per name; `texts` may say more beside a name."""
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        out = {}
        for name in names:
            cb = _check(esc((texts or {}).get(name, name)))
            cb.set_active(name in ticked)
            cb.connect("toggled", self.update)
            box.pack_start(cb, False, False, 0)
            out[name] = cb
        if not names:
            box.pack_start(_label(esc("(none in AI space)")), False, False, 0)
        self.row(heading, box)
        return out

    def _line(self, command=None, why=None) -> None:
        """Under the heading, the command (a shown argv), or why OK is off."""
        _set(self.runs, esc(RUNS if why is None else OK_OFF))
        _set(self.preview, command if why is None else esc(""))
        _set(self.error, esc("" if why is None else why))
        self.preview.set_visible(why is None)
        self.error.set_visible(why is not None)

    def refuse(self, why) -> None:
        self._line(why=why)
        self.ok.set_sensitive(False)

    def build(self) -> list:
        raise NotImplementedError

    def argv(self) -> list:
        return self.build()

    def done_building(self):
        self._ready = True
        self.update()

    def update(self, *_):
        if not self._ready:
            return
        try:
            argv = self.build()
        except gm.FormError as e:
            self.refuse(str(e))
            return
        except Exception as e:                # never leave an old command on show
            self.refuse(f"the form cannot build a command ({type(e).__name__})")
            return
        self._line(command=gm.shown(argv))
        self.ok.set_sensitive(True)


class ConfirmForm(Form):
    """No fields: the command and what it does, to read before OK. The intro
    and the red `warning` are plain text, or text of several lines escaped
    already (`esc_lines`)."""

    def __init__(self, parent, title, ok_label, intro, argv, warning=None):
        super().__init__(parent, title, ok_label, intro)
        self._argv = argv
        if warning:
            _set(self.warning, warning if isinstance(warning, gm.Shown) else esc(warning))
        self.done_building()

    def build(self):
        return list(self._argv)


class LeadFields:
    """The lead's source, name, network and model, shared by the new-project
    form and the change-lead form. The model is a remote endpoint or a
    self-hosted model qube; choosing a model qube takes the lead's network to
    none, which the form shows in the network field and in its command."""

    SOURCES = (("template", "a fresh qube from a template"),
               ("clone", "a clone of one of the hub's AppVMs or standalones"),
               ("promote", "one of the hub's AppVMs or standalones, promoted in place"))
    MODELS = (("remote", "a remote endpoint, host:port, reached through the lead's network"),
              ("qube", "a self-hosted model qube: the lead then has no network"))

    def add_lead_fields(self, fleet_rows, gw_rows, hub, space, model_hint, slot=None,
                        current_qube=None):
        """`space` gives the project's name space (`ai-<label>-`) when called.
        The networks offered are the enrolled gateways, from `gw_rows`. `slot`
        and `current_qube`: a lead change's project, and its model qube now,
        which the model-qube field offers to keep or to take away."""
        self._fleet, self._gateways, self._hub, self._space = fleet_rows, gw_rows, hub, space
        self._slot, self._current_qube = slot, current_qube
        self._netvm_before = None
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.source = {}
        group = None
        for ident, text in self.SOURCES:
            rb = _radio(group, esc(text))
            group = group or rb
            _named(rb, esc(f"lead from {ident}"))
            rb.connect("toggled", self._source_changed)
            box.pack_start(rb, False, False, 0)
            self.source[ident] = rb
        self.row("The lead is", box)
        self.origin = self.combo("Made from", [])
        self.standalone = _check(esc("a standalone: its own copy of the template's root, so what "
                                     "is installed in it stays after a restart, and so does "
                                     "anything a compromised agent leaves there"))
        _named(self.standalone, esc("lead class standalone"))
        self.standalone.connect("toggled", self.update)
        self.row("Standalone lead", self.standalone)
        name_box = Gtk.Box(spacing=2)
        self.lead_space = _label(esc(space()))
        _named(self.lead_space, esc("lead name prefix"))
        self.lead_name = Gtk.Entry()
        _placeholder(self.lead_name, esc("lead"))
        _named(self.lead_name, esc("Lead name"))
        self.lead_name.connect("changed", self.update)
        name_box.pack_start(self.lead_space, False, False, 0)
        name_box.pack_start(self.lead_name, True, True, 0)
        self.row("Lead name", name_box)
        self.lead_netvm = self.combo(
            "Lead network",
            [("", esc("not set: a new lead gets none, a promoted one keeps its own"))]
            + [(n, esc(gm.network_text(n, gw_rows)))
               for n in gm.network_choices(gw_rows)])
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.model_kind = {}
        group = None
        for ident, text in self.MODELS:
            rb = _radio(group, esc(text))
            group = group or rb
            _named(rb, esc(f"lead's model: {ident}"))
            box.pack_start(rb, False, False, 0)
            self.model_kind[ident] = rb
        self.row("The lead's model", box)
        self.model = self.entry("Lead's model endpoint", model_hint)
        options = gm.model_qube_options(fleet_rows, hub, slot, current_qube, keep=True)
        self.model_qube = self.combo("Model qube", [(i, esc(t)) for i, t in options],
                                     active="" if current_qube else None, preselect=False)
        self.qube_info = _label(esc(""), wrap=True)
        self.row("The model qube", self.qube_info)
        self.lead_info = _label(esc(""), wrap=True)
        self.row("The lead's network", self.lead_info)
        if current_qube:
            self.model_kind["qube"].set_active(True)
        for rb in self.model_kind.values():
            rb.connect("toggled", self._model_changed)
        self._source_changed()
        self._model_changed()

    def _model_changed(self, *_):
        """A model qube means no network for the lead: the network field shows
        none and is off while it is chosen, and gets back what it had after."""
        qube = self.model_kind["qube"].get_active()
        self.model.set_sensitive(not qube)
        self.model_qube.set_sensitive(qube)
        if qube and self.lead_netvm.get_sensitive():
            self._netvm_before = self.lead_netvm.get_active_id()
            self.lead_netvm.set_active_id("none")
            self.lead_netvm.set_sensitive(False)
        elif not qube and not self.lead_netvm.get_sensitive():
            self.lead_netvm.set_active_id(self._netvm_before or "")
            self.lead_netvm.set_sensitive(True)
        self.update()

    def model_choice(self):
        """("remote", None), or ("qube", the field's choice): a qube's name,
        "" to keep the project's model qube, "none" to take it away, or None
        while nothing is chosen."""
        if not self.model_kind["qube"].get_active():
            return "remote", None
        return "qube", self.model_qube.get_active_id()

    def model_red_lines(self, fleet_rows) -> list:
        """What the form says in red about the model, worked out from
        `fleet_rows`: a promoted lead that loses its network, and a model qube
        that already serves another project."""
        kind, qube = self.model_choice()
        if kind != "qube":
            return []
        lead = self.origin.get_active_id() if self.lead_source() in ("promote", "existing") \
            else None
        return gm.model_qube_red(qube, lead, self._slot, fleet_rows).splitlines()

    def lead_model_values(self, source, origin, netvm, typed, carried=None, change=False):
        """(model endpoint, model qube) as the form sends them, with the lines
        under the fields said first: where the lead will be, and what OK does
        to the model qube. A lead change that keeps the project's model qube
        sends neither. The command judges whether the lead needs an endpoint."""
        kind, choice = self.model_choice()
        _set(self.qube_info, esc(gm.model_qube_info(choice, self._fleet, self._slot,
                                                    self._current_qube) if kind == "qube" else ""))
        if kind == "remote":
            self.lead_network(source, origin, netvm, carried, change)
            return (typed or "").strip() or None, None
        self.lead_network(source, origin, netvm, carried, change, qube=choice or "")
        if not len(self.model_qube.get_model()):
            raise gm.FormError(gm.no_model_qube(self._hub))
        return None, gm.chosen_model_qube(choice, self._current_qube) or None

    def red_changed(self, fleet_rows):
        """Why OK may no longer run what the form showed in red, or None: the
        red text, worked out from the fleet as it is now, `fleet_rows`, is
        not the text worked out from the fleet the form was opened on."""
        if self.red_text(fleet_rows) != self.red_text(self._fleet):
            return ("what this form says in red has changed since it opened (a qube's network, "
                    "or the projects a model qube serves): open the form again")
        return None

    def red_text(self, fleet_rows) -> str:
        return "\n".join(self.model_red_lines(fleet_rows))

    def lead_source(self):
        return next((k for k, rb in self.source.items() if rb.get_active()), None)

    def _name_field(self):
        """The lead name: typed for a fresh or cloned lead; a promoted lead
        keeps its own."""
        named = self.lead_source() not in ("promote", "existing")
        self.lead_name.set_sensitive(named)
        self.lead_space.set_sensitive(named)
        _placeholder(self.lead_name, esc("lead"))

    def lead_class(self) -> str:
        """"standalone" when ticked for a lead from a template, else "appvm": a
        cloned or promoted lead keeps its source's class."""
        return "standalone" if self.lead_source() == "template" \
            and self.standalone.get_active() else "appvm"

    def _source_changed(self, *_):
        source = self.lead_source()
        # Only a lead from a template has a class to choose.
        self.standalone.set_sensitive(source == "template")
        if source != "template":
            self.standalone.set_active(False)
        names = (gm.lead_templates(self._fleet) if source == "template"
                 else gm.existing_leads(self._fleet, getattr(self, "_projects", ()))
                 if source == "existing" else gm.hubs_own_qubes(self._fleet, self._hub))
        _fill(self.origin, [(n, esc(n)) for n in names])
        if names:
            self.origin.set_active(0)
        self._name_field()
        self.update()

    def lead_values(self):
        """(source, origin, full name or None, network, model as typed). A
        promoted lead keeps its own name, so the field is ignored for it."""
        source = self.lead_source()
        netvm = self.lead_netvm.get_active_id() or None
        space = self._space()
        _set(self.lead_space, esc(space))
        typed = self.lead_name.get_text() if source not in ("promote", "existing") else ""
        return (source, self.origin.get_active_id(), gm.lead_name_from(typed, space), netvm,
                self.model.get_text())

    def lead_network(self, source, origin, netvm, carried=None, change=False, qube=None):
        """The network the new lead will have, said under the fields with what
        it asks of the model. `qube`: the model qube chosen, if any."""
        net = gm.lead_network(source, origin, netvm, self._fleet)
        _set(self.lead_info, esc(gm.lead_info(net, carried, change, qube, self._current_qube)))
        return net


class NetworkFields:
    """Worker networks: tick the allowed ones, choose the default among them.
    The choices are the enrolled gateways and none, each marked with what to
    know about it."""

    def add_network_fields(self, choices, ticked=(), default=None, gw_rows=()):
        self.nets = self.checks("Worker networks", choices, ticked,
                                {n: gm.network_text(n, gw_rows)
                                 for n in choices})
        self.default_net = self.combo("Default worker network", [])
        for cb in self.nets.values():
            cb.connect("toggled", self._nets_changed)
        self._nets_changed(default=default)

    def _nets_changed(self, *_, default=None):
        current = default or self.default_net.get_active_id()
        ticked = [n for n, cb in self.nets.items() if cb.get_active()]
        _fill(self.default_net, [(n, esc(n)) for n in ticked])
        if current in ticked:
            self.default_net.set_active_id(current)
        elif ticked:
            self.default_net.set_active(0)
        self.update()

    def network_values(self) -> list:
        ticked = [n for n, cb in self.nets.items() if cb.get_active()]
        first = self.default_net.get_active_id()
        return ([first] if first in ticked else []) + [n for n in ticked if n != first]


class ProjectForm(Form, LeadFields, NetworkFields):
    """A new project."""

    LABEL_HINT = "1-8 lowercase letters or digits"
    SOURCES = LeadFields.SOURCES + (
        ("existing", "a lead that already wears its slot's badges, with no record (a 1.x "
                     "project after the migration): its members come back as they are"),)

    def __init__(self, parent, fleet_rows, gw_rows, hub, prefix=names.DEFAULT_NAME_PREFIX, project_rows=()):
        super().__init__(parent, "New project", "Create project",
                         "A project is a lead, the workers it creates, and optionally a dump "
                         "sink. The lead's own template is approved first when it is in AI space. "
                         "The networks are the enrolled gateways (the Gateways tab). The lead's "
                         "model is a remote endpoint or a self-hosted model qube. A lead with a "
                         "network needs its model endpoint: qmcp writes the lead's firewall to "
                         "allow that endpoint, DNS when it is a host name, and nothing else; a "
                         "lead with no network takes none. A lead whose model is a qube has no "
                         "network, and reaches the qube on port 11434: the qube leaves p00, loses "
                         "its network and is guarded.")
        self.prefix = prefix
        self._projects = list(project_rows or ())
        self.label_entry = self.entry("Label", self.LABEL_HINT)
        self.add_lead_fields(fleet_rows, gw_rows, hub, self.space,
                             "host:port, e.g. api.anthropic.com:443")
        self.templates = self.checks("More approved templates",
                                     gm.approved_template_choices(fleet_rows))
        self.add_network_fields(gm.network_choices(gw_rows), gw_rows=gw_rows)
        self.quota = self.entry("Workers' disk quota", "e.g. 20G")
        self.dump = _check(esc("also create its dump sink"))
        self.dump.connect("toggled", self.update)
        self.row("Dump sink", self.dump)
        self.done_building()

    def space(self) -> str:
        label = self.label_entry.get_text().strip()
        return f"{self.prefix}{label or '<label>'}-"

    def build(self):
        _set(self.warning, esc_lines(self.red_text(self._fleet)))
        label = self.label_entry.get_text().strip()
        source, origin, name, netvm, typed = self.lead_values()
        model, qube = self.lead_model_values(source, origin, netvm, typed)
        templates = [n for n, cb in self.templates.items() if cb.get_active()]
        return gm.create_project(
            label, source, origin, name, netvm, templates,
            self.network_values(), self.quota.get_text(),
            self.dump.get_active(), model, qube, lead_class=self.lead_class())


class EditForm(Form, NetworkFields):
    def __init__(self, parent, fleet_rows, gw_rows, record):
        super().__init__(parent, f"Edit project {record.get('label')}", "Apply",
                         "Only what you change is sent. Workers keep their networks, and a "
                         "network still in use by a worker cannot be taken off the list. A "
                         "changed list holds only enrolled gateways that still qualify, or none: "
                         "one marked NOT USABLE can be taken off it, not kept on it.")
        self.record = record
        current_t = list(record.get("templates") or ())
        names = sorted(set(gm.approved_template_choices(fleet_rows)) | set(current_t))
        self.templates = self.checks("Approved templates", names, current_t)
        current_n = ["none" if n is None else n for n in record.get("networks") or ()]
        choices = gm.network_choices(gw_rows)
        choices += [n for n in current_n if n not in choices]
        self.add_network_fields(choices, current_n, current_n[0] if current_n else None,
                                gw_rows=gw_rows)
        self.quota = self.entry("Workers' disk quota", "e.g. 20G",
                                gm.quota_text(record.get("quota")))
        self.done_building()

    def build(self):
        rec = self.record
        templates = [n for n, cb in self.templates.items() if cb.get_active()]
        networks = self.network_values()
        current_n = ["none" if n is None else n for n in rec.get("networks") or ()]
        same_networks = (networks[:1] == current_n[:1] and set(networks) == set(current_n))
        quota = self.quota.get_text().strip()
        templates = None if set(templates) == set(rec.get("templates") or ()) else templates
        return gm.edit_project(
            rec.get("label"), templates=templates,
            networks=None if same_networks else networks,
            quota=None if quota == gm.quota_text(rec.get("quota")) else quota)


class LeadForm(Form, LeadFields):
    """A project's new lead."""

    def __init__(self, parent, fleet_rows, gw_rows, hub, record, prefix=names.DEFAULT_NAME_PREFIX, project_rows=()):
        old = record.get("lead")
        carried, qube = record.get("model"), record.get("model_qube")
        super().__init__(
            parent, f"Change the lead of {record.get('label')}", "Change lead",
            (f"A new lead takes over. The old lead, {old}, is kept as a worker of this project "
             "or removed, as you choose below; a kept lead keeps its name, so the new one needs "
             "another. Kept, it keeps its network if the project lists it; otherwise the tick "
             "below adds that network to the list, and without the tick it goes to no network."
             if old else "The project has no lead: the new one takes over its workers.")
            + (f" The project's model is the model qube {qube}: a new lead with no network keeps "
               "it, and one with a network needs a model endpoint, which replaces it; qmcp writes "
               "its firewall to allow that endpoint, DNS when it is a host name, and nothing "
               "else." if qube else
               " A new lead with a network takes the model endpoint you give, or else the "
               f"project's ({carried or 'none on record'}); qmcp writes its firewall to allow "
               "that endpoint, DNS when it is a host name, and nothing else. A new lead whose "
               "model is a qube has no network."))
        self.record = record
        self.prefix = prefix
        self._projects = list(project_rows or ())
        self.add_lead_fields(fleet_rows, gw_rows, hub, self.space,
                             f"empty: the project's, {carried}" if carried else
                             "host:port; the project has none on record",
                             record.get("slot"), qube)
        self.old_lead = None
        self.add_old = None
        if old:
            # No default: removing a qube must be chosen, never left to a missed tick.
            self.old_lead = self.combo("The old lead", [
                ("keep", esc(f"keep {old} as a worker of this project")),
                ("remove", esc(f"remove {old}, with everything in it")),
            ], preselect=False)
            # Only with keep, as the command has it: unticked and off otherwise.
            self.add_old = _check(esc(f"add {old}'s network to the worker networks, so it "
                                      "keeps it as a worker"))
            self.add_old.set_sensitive(False)
            self.add_old.connect("toggled", self.update)
            self.row("Its network", self.add_old)
            self.old_info = _label(esc(""), wrap=True)
            self.row("Kept as a worker", self.old_info)
            self.old_lead.connect("changed", self._old_changed)
        self.done_building()

    def space(self) -> str:
        return f"{self.prefix}{self.record.get('label')}-"

    def _old_changed(self, *_):
        keep = self.old_lead.get_active_id() == "keep"
        if not keep and self.add_old.get_active():
            self.add_old.set_active(False)
        self.add_old.set_sensitive(keep)

    def red_text(self, fleet_rows) -> str:
        """A removal, then what the model choice does that the form says in red."""
        old = self.record.get("lead")
        lines = ([f"{old} will be removed, with everything in it. This cannot be undone."]
                 if old and self.old_lead.get_active_id() == "remove" else [])
        lines += self.model_red_lines(fleet_rows)
        return "\n".join(lines)

    def build(self):
        old = self.record.get("lead")
        keep = add = False
        _set(self.warning, esc_lines(self.red_text(self._fleet)))
        if old:
            choice = self.old_lead.get_active_id()
            _set(self.old_info, esc(""))
            if choice is None:
                raise gm.FormError(f"choose what happens to the old lead, {old}")
            keep = choice == "keep"
            add = self.add_old.get_active()
        source, origin, name, netvm, typed = self.lead_values()
        if old:
            _set(self.old_info, esc(gm.old_lead_network(self.record, self._fleet,
                                                        self._gateways, keep, add)))
        model, qube = self.lead_model_values(source, origin, netvm, typed,
                                             self.record.get("model"), change=True)
        return gm.change_lead(self.record.get("label"), source, origin, name, netvm, keep,
                              model, add, qube, self.lead_class())


class DumpForm(Form):
    """A dump sink; the command refuses a name it does not take."""

    def __init__(self, parent, key, default_name):
        super().__init__(parent, f"Dump sink for {key}", "Create sink",
                         "A fresh qube with no network, outside AI space, that the members "
                         "copy into without a dialog.")
        self.key, self.default_name = key, default_name
        self.sink_name = self.entry("Sink name", f"default: {default_name}")
        self.done_building()

    def build(self):
        typed = self.sink_name.get_text().strip() or None
        return gm.add_dump(self.key, typed)


class MoveForm(Form):
    def __init__(self, parent, row, records):
        super().__init__(parent, f"Move {row.get('name')}", "Move",
                         "Its network does not change, so a project takes it only on one of "
                         "its worker networks. A move out of one slot into another needs the "
                         "tick.")
        self.row_data = row
        self.current = (row.get("slot") or "") or None
        self._records = records
        targets = [(t, esc(text)) for t, text in gm.move_targets(records)]
        self.target = self.combo("Into", targets)
        self.confirm = _check(esc("yes, move it: what it holds goes with it"))
        self.confirm.connect("toggled", self.update)
        self.row("Confirm", self.confirm)
        # The operator's way to make an existing qube a project proxy.
        self.proxy = _check(esc("make it the slot's project proxy: it provides network to "
                                "that slot's members only, and AI manages it"))
        self.proxy.set_active(row.get("proxy") is True)
        self.proxy.set_sensitive(row.get("proxy") is not True)
        self.proxy.connect("toggled", self.update)
        self.row("Proxy", self.proxy)
        self.done_building()

    def _target_slot(self, target):
        if target in (None, "none"):
            return None
        if target == "p00":
            return "p00"
        return next((s for s, r in self._records.items() if r.get("label") == target), None)

    def build(self):
        target = self.target.get_active_id()
        slot = self._target_slot(target)
        moving = target is not None and (self.current or None) != slot
        tick = gm.move_tick(self.current, slot) if moving else None
        needs = tick is not None
        self.confirm.set_sensitive(needs)
        if needs and not self.confirm.get_active():
            raise gm.FormError(tick)
        proxy = self.proxy.get_active() and self.row_data.get("proxy") is not True
        return gm.move(self.row_data.get("name"), target, confirm=needs, proxy=proxy)


class RevokeForm(Form):
    def __init__(self, parent, name, note=""):
        """`note`: what revoking it means beyond that (`guimodel.revoke_note`)."""
        super().__init__(parent, f"Revoke {name}", "Revoke",
                         f"Takes it out of AI space: removes {names.UMBRELLA} and every other qmcp "
                         f"badge but {names.badge('guarded')}, which stays and only keeps AI space out, so "
                         "the hub and every lead lose it and qmcp no longer sees it (bringing "
                         "it back is a step you take in dom0). Its default disposable is set to "
                         "none, and it is killed if it runs, which stops what the hub had "
                         "running in it, unless you leave it running. The qube itself is not "
                         "removed, unless you tick Remove: then it is killed and removed with "
                         "its storage, which cannot be undone; a remove Qubes refuses (another "
                         "qube or a global setting uses it) leaves it revoked and killed, not "
                         "removed, and the report says so."
                         + (f" {note}" if note else ""))
        self.qube_name = name
        self.keep = _check(esc("leave it running"))
        self.keep.connect("toggled", self.update)
        self.row("Power", self.keep)
        self.remove = _check(esc("then remove it and its storage (cannot be undone)"))
        self.remove.connect("toggled", self.update)
        self.row("Remove", self.remove)
        self.done_building()

    def build(self):
        remove = self.remove.get_active()
        _set(self.warning, esc(f"Removes {self.qube_name} and its storage after the revoke: "
                               f"this cannot be undone." if remove else ""))
        return gm.role("revoke", self.qube_name, keep_running=self.keep.get_active(),
                       remove=remove)


class AddForm(Form):
    """Manage or guard a qube outside AI space."""

    def __init__(self, parent, fleet_rows, hub, sinks):
        super().__init__(parent, "Add a qube to AI space", "Add", gm.ADD_INTRO)
        names = gm.outside_choices(fleet_rows, hub, sinks)
        self.qube = self.combo("Qube", [(n, esc(n)) for n in names], preselect=False)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.guarded = _radio(None, esc("guarded"))           # the default: the lesser authority
        self.managed = _radio(self.guarded, esc("managed"))
        for rb in (self.guarded, self.managed):
            rb.connect("toggled", self.update)
            box.pack_start(rb, False, False, 0)
        self.row("As", box)
        self.done_building()

    def build(self):
        name = self.qube.get_active_id()
        action = "manage" if self.managed.get_active() else "guard"
        return gm.role(action, name)


class SettingsForm(Form):
    """The pool cap, the private-volume cap, birth egress and keep-days: only what
    changed is sent. A field left as it was read is unchanged, and birth
    egress starts on `unchanged`."""

    def __init__(self, parent, settings, gw_rows, fleet_rows=()):
        super().__init__(parent, "Edit settings", "Apply", gm.SETTINGS_INTRO)
        self.values = dict(settings or {})
        v = self.values
        self.pool_cap = self.entry("Pool cap (all of AI space)", "e.g. 200G",
                                   gm.quota_text(v.get("pool_cap")))
        self.used = _label(esc(gm.in_use_text(v.get("ai_space_bytes"))), wrap=True)
        self.row("In use", self.used)
        self.private_cap = self.entry("Private-volume cap (one qube)", "e.g. 20G",
                                      gm.quota_text(v.get("private_cap")))
        self.birth_egress = self.combo(
            "Birth egress", [(i, esc(t)) for i, t in gm.egress_choices(v.get("birth_egress"),
                                                                       gw_rows, fleet_rows)],
            active="unchanged")
        # As read; left so, it is not sent. One that did not read starts empty:
        # typing a value is then a change, never a value the form guessed.
        self.keep_read = gm.keep_days_field(v.get("audit_keep_days"))
        self.keep_days = self.entry("Keep rotated audit logs", "days, e.g. 90, or off",
                                    self.keep_read)
        self.done_building()

    def build(self):
        v = self.values
        pool = self.pool_cap.get_text().strip()
        private = self.private_cap.get_text().strip()
        pool = None if pool == gm.quota_text(v.get("pool_cap")) else pool
        private = None if private == gm.quota_text(v.get("private_cap")) else private
        egress = self.birth_egress.get_active_id()
        keep = self.keep_days.get_text().strip()
        keep = None if keep == self.keep_read else keep
        return gm.settings_set(pool, private, None if egress in (None, "unchanged") else egress,
                               keep)


class SetupForm(Form):
    """The one-time setup: both caps, as `qmcp setup` needs them. Off, with
    the reason, once qmcp-mgmt is set up."""

    def __init__(self, parent, settings):
        super().__init__(parent, gm.setup_title(), "Set up", gm.SETUP_INTRO)
        self.settings = dict(settings or {})
        self.pool_cap = self.entry("Pool cap (all of AI space)", "e.g. 200G", "")
        self.private_cap = self.entry("Private-volume cap (one qube)", "e.g. 20G", "")
        self.done_building()

    def build(self):
        why = gm.setup_refusal(self.settings)
        if why:
            raise gm.FormError(why)
        return gm.setup(self.pool_cap.get_text(), self.private_cap.get_text())


class ProposalForm(Form):
    """Accept, reject or close one proposal. Accept's command carries the
    fingerprint of the `show` on display, and, when the second tick was given
    beside the reasons (which its form repeats in red), `--yes` with the digest
    of those reasons from the same show. Close runs the same `reject` as
    Reject, for a proposal the command says needs closing. At OK the window
    checks that the show on display is still the one this form was opened on."""

    #: action -> (title, OK button, what the form says it does)
    KINDS = {
        "accept_proposal": ("Accept proposal {}", "Accept", gm.accept_intro),
        "reject_proposal": ("Reject proposal {}", "Reject", gm.reject_intro),
        "close_proposal": ("Close proposal {}", "Close", gm.close_intro),
    }

    def __init__(self, parent, doc, ident, ticked=False):
        title, ok, intro = self.KINDS[ident]
        super().__init__(parent, title.format(doc.get("id")), ok, intro(doc))
        if ident == "accept_proposal":
            _set(self.warning, gm.second_tick_text(doc))
        self.doc, self.ident, self.ticked = doc, ident, ticked
        self.done_building()

    def build(self):
        if self.ident == "accept_proposal":
            return gm.accept_proposal(self.doc.get("id"), self.doc.get("sha256"),
                                      gm.tick_of(self.doc) if self.ticked else None)
        return gm.reject_proposal(self.doc.get("id"))


class FirewallForm(Form):
    """A change to a lead's firewall, made from the view's last read: the
    rules now, as you accepted them and live, and what they become, side by
    side under the fields."""

    def __init__(self, parent, title, ok_label, intro, doc):
        super().__init__(parent, title, ok_label, intro)
        self.set_default_size(900, -1)
        self.doc = doc
        self.key = doc.get("project")

    def add_compare(self, columns):
        grid = Gtk.Grid(column_spacing=12, row_spacing=4, column_homogeneous=True)
        self.compare = []
        for i, (heading, text) in enumerate(columns):
            grid.attach(_label(esc(heading)), i, 0, 1, 1)
            view = _text_view()
            _set_lines(view, text)
            _named(view, esc(heading))
            grid.attach(_scrolled(view, 110), i, 1, 1, 1)
            self.compare += [view]
        self.wide(grid)

    def show_compare(self, columns):
        for view, (_, text) in zip(self.compare, columns):
            _set_lines(view, text)


class ModelForm(FirewallForm):
    def __init__(self, parent, doc, read_at=None):
        super().__init__(parent, f"The lead's model endpoint, {doc.get('project')}", "Set model",
                         gm.model_intro(doc), doc)
        self.model = self.entry("Model endpoint", f"host:port; now {doc.get('model') or 'none'}")
        self.add_compare(gm.rules_compare(self.doc, gm.model_rules("")))
        self.done_building()

    def build(self):
        text = self.model.get_text()
        self.show_compare(gm.rules_compare(self.doc, gm.model_rules(text)))
        return gm.set_lead_model(self.key, text)


class RulesForm(FirewallForm):
    def __init__(self, parent, doc, read_at=None):
        super().__init__(parent, f"The lead's firewall rules, {doc.get('project')}", "Set rules",
                         gm.rules_intro(doc), doc)
        start = doc.get("accepted") if isinstance(doc.get("accepted"), list) else doc.get("live")
        self._shown = list(start) if isinstance(start, list) else []
        self.rules_view = Gtk.TextView(monospace=True)
        _named(self.rules_view, esc("rules, one per line"))
        if self._shown:
            _set_lines(self.rules_view, gm.esc_items(self._shown))
        self.rules_view.get_buffer().connect("changed", self.update)
        self.row("Rules, one per line", _scrolled(self.rules_view, 120))
        self.add_compare(gm.rules_compare(self.doc, self._shown))
        self.done_building()

    def typed(self) -> list:
        buf = self.rules_view.get_buffer()
        return gm.typed_rules(buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False),
                              self._shown)

    def build(self):
        rules = self.typed()
        self.show_compare(gm.rules_compare(self.doc, rules))
        return gm.set_lead_rules(self.key, rules)


class AcceptRulesForm(FirewallForm):
    def __init__(self, parent, doc, read_at=None):
        super().__init__(parent, f"Accept the current rules of {doc.get('lead')}",
                         "Accept rules", gm.accept_rules_intro(doc, read_at), doc)
        self.add_compare(gm.rules_compare(self.doc))
        self.done_building()

    def build(self):
        return gm.accept_lead_rules(self.key)


class ModelQubeForm(FirewallForm):
    """The project's self-hosted model qube, or none. A model qube means no
    network for the lead: on a lead that has one, the form says in red before
    OK that it loses it; a qube that already serves another project carries
    the command's warning, in red too. Both are worked out from the fleet the
    form opened on, and OK refuses once they read differently."""

    def __init__(self, parent, doc, read_at=None, fleet_rows=(), hub=None):
        super().__init__(parent, f"The lead's model qube, {doc.get('project')}", "Set model qube",
                         gm.model_qube_intro(doc), doc)
        self.set_default_size(620, -1)              # no rules side by side: nothing is written
        self._fleet, self._hub = list(fleet_rows or ()), hub
        options = gm.model_qube_options(self._fleet, hub, doc.get("slot"), doc.get("model_qube"))
        self.model_qube = self.combo("Model qube", [(i, esc(t)) for i, t in options],
                                     preselect=False)
        self.info = _label(esc(""), wrap=True)
        self.row("What OK does", self.info)
        self.done_building()

    def red_text(self, fleet_rows) -> str:
        """The lead that loses its network, and a qube shared with another
        project."""
        choice = self.model_qube.get_active_id()
        return gm.model_qube_red(choice, self.doc.get("lead"), self.doc.get("slot"), fleet_rows)

    def red_changed(self, fleet_rows):
        if self.red_text(fleet_rows) != self.red_text(self._fleet):
            return ("what this form says in red has changed since it opened (the lead's network, "
                    "or the projects the model qube serves): open the form again")
        return None

    def build(self):
        choice = self.model_qube.get_active_id()
        _set(self.warning, esc_lines(self.red_text(self._fleet)))
        _set(self.info, esc(gm.model_qube_info(choice, self._fleet, self.doc.get("slot"),
                                               self.doc.get("model_qube"))))
        if not len(self.model_qube.get_model()):
            raise gm.FormError(gm.no_model_qube(self._hub))
        if not choice:
            raise gm.FormError("choose the model qube, or none")
        return gm.set_lead_model_qube(self.key, choice)


# ======================================================================= the window

class Window(Gtk.Window):
    """The tree of AI space and projects with each lead's firewall, the hub's
    proposals, the enrolled gateways, the check light, the audit log and the
    settings; every command that changes something, but `restored accept
    --all` (Accept all names the qubes it shows) and what the timers run, is a
    button and a form."""

    ACTIONS = (
        ("new_project", "New project..."), ("edit_project", "Edit project..."),
        ("change_lead", "Change lead..."), ("remove_lead", "Remove lead..."),
        ("add_dump", "Dump sink..."), ("delete_project", "Delete project..."),
        ("finish_delete", "Finish delete..."), ("move", "Move..."), ("manage", "Manage..."),
        ("guard", "Guard..."),
        ("revoke", "Revoke..."), ("add_to_ai_space", "Add a qube to AI space..."),
        ("set_model", "Set lead model..."), ("set_rules", "Set lead rules..."),
        ("accept_rules", "Accept current rules..."), ("set_model_qube", "Set model qube..."),
        ("accept_restored", "Accept restored..."), ("reject_restored", "Reject restored..."),
    )
    #: The Check tab's: accept every qube held for review (the step after a
    #: restore).
    CHECK_ACTIONS = (("accept_all_restored", "Accept all held..."),)
    #: The Settings tab's.
    SETTINGS_ACTIONS = (("edit_settings", "Edit settings..."), ("set_up", "Set up..."))
    #: The forms that change a lead's firewall or model: action -> (form, title).
    FIREWALL_FORMS = {"set_model": (ModelForm, "Set lead model"),
                      "set_rules": (RulesForm, "Set lead rules"),
                      "accept_rules": (AcceptRulesForm, "Accept current rules"),
                      "set_model_qube": (ModelQubeForm, "Set model qube")}

    def __init__(self, runner=None, report=None, show_forms=True):
        super().__init__(title="qubes-mcp")
        self.set_default_size(1240, 760)
        self.runner = runner or Runner()
        self.report = report or self._report_dialog
        self.show_forms = show_forms
        self.busy = False
        #: The change that runs while `busy`, as the close question names it.
        self.running = ""
        self.pending = 0
        self.again = False
        #: Every read of the last refresh succeeded. Until one has, the window
        #: changes nothing: a failed read must never pass for the fleet's state.
        self.complete = False
        #: The view on show was read by a refresh that started after the last
        #: change: False from the moment any refresh starts until one lands
        #: whole. While it is False the changes that grant or move authority
        #: are off, and a form open on the old view refuses at OK.
        self.fresh = False
        #: Counts the complete refreshes: a form remembers it, and refuses at
        #: OK when the window has read the fleet again since it opened.
        self.view_gen = 0
        self.records_read = False
        #: Whether `list` and `settings` have ever read: before, their empty
        #: values are no state, and the window says "not read".
        self.fleet_read = self.settings_read = False
        #: When the qubes, records, audit lines and settings on show were read,
        #: in one complete refresh; None before the first.
        self.view_time = None
        self.reads: dict = {}
        self.errors: dict = {}
        self.fleet: list = []
        self.project_rows: list = []
        self.records: dict = {}
        self.settings: dict = {}
        self.check_doc = None
        self.audit_rows: list = []
        #: The caller the Audit tab shows, or None for every caller; the caller
        #: the rows on show were read for; and the one a refresh's read was
        #: started for, so rows are never shown under another caller's name.
        self.audit_caller = None
        self.audit_rows_caller = None
        self._audit_read_for = None
        #: When the rows on show were read.
        self.audit_rows_at = None
        #: The lines on show could not be read: none are shown, and said so.
        self.audit_unread = False
        #: `audit status --json` of the last complete refresh; never shown
        #: before one has read it.
        self.audit_status: dict = {}
        self.audit_status_read = False
        self.proposal_rows: list = []
        self.proposals_read = False
        self.gateways: list = []
        self.gateways_read = False
        self.gateway_selected = None
        #: The rows of `restored list --json`, as the last complete refresh
        #: read them: what came back from a backup or a copy, held or not yet.
        self.restored_rows: list = []
        self.restored_read = False
        #: The selected proposal, as its last `show` read it.
        self.pane = gm.ProposalPane()
        #: The selected project's lead firewall, as its last read gave it.
        self.fw_pane = gm.FirewallPane()
        self._filling = False         # the list is being rebuilt: not a new selection
        self._gateways_filling = False
        self._tree_filling = False
        self._tick_key = None         # what the second tick on show answers
        self.nodes: dict = {}
        self.selected = None
        self.last_form = None
        self._css()
        self._build()

    # ------------------------------------------------------------------ layout
    def _css(self):
        screen = Gdk.Screen.get_default()
        if screen is None:
            return
        provider = Gtk.CssProvider()
        provider.load_from_data(CSS)
        Gtk.StyleContext.add_provider_for_screen(screen, provider,
                                                 Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)

    def _build(self):
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.add(outer)
        top = Gtk.Box(spacing=12)
        for side in ("start", "end", "top"):
            getattr(top, f"set_margin_{side}")(8)
        self.light = _label(esc("qmcp check: not run yet"))
        self.light.get_style_context().add_class("qmcp-light")
        self.light.get_style_context().add_class("qmcp-UNKNOWN")
        _named(self.light, esc("check light"))
        self.checked = _label(esc(""))
        self.status = _label(esc("Starting"))
        _named(self.status, esc("status"))
        self.status.set_ellipsize(Pango.EllipsizeMode.END)
        self.spinner = Gtk.Spinner()
        top.pack_start(self.light, False, False, 0)
        top.pack_start(self.checked, False, False, 0)
        top.pack_start(self.status, True, True, 0)
        top.pack_end(_button(esc("Refresh"), lambda *_: self.refresh()), False, False, 0)
        top.pack_end(self.spinner, False, False, 0)
        outer.pack_start(top, False, False, 0)

        self.notebook = Gtk.Notebook()
        outer.pack_start(self.notebook, True, True, 0)
        self.notebook.append_page(self._qubes_page(), _label(esc("Qubes")))
        self.proposals_tab = _label(esc(gm.proposals_tab(None)))
        self.notebook.append_page(self._proposals_page(), self.proposals_tab)
        self.notebook.append_page(self._gateways_page(), _label(esc("Gateways")))
        self.notebook.append_page(self._check_page(), _label(esc("Check")))
        self.notebook.append_page(self._audit_page(), _label(esc("Audit")))
        self.notebook.append_page(self._settings_page(), _label(esc("Settings")))

    def _qubes_page(self):
        paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        self.store = Gtk.TreeStore(*([str] * (1 + len(gm.COLUMNS))))
        self.tree = Gtk.TreeView(model=self.store)
        for i, (_, heading) in enumerate(gm.COLUMNS):
            _column(self.tree, esc(heading), i + 1, expand=(i == 0))
        _named(self.tree, esc("qubes and projects"))
        self.tree.get_selection().connect("changed", self._on_select)
        paned.pack1(_scrolled(self.tree), True, False)

        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for side in ("start", "end", "top", "bottom"):
            getattr(right, f"set_margin_{side}")(8)
        self.details = Gtk.Grid(column_spacing=12, row_spacing=4)
        right.pack_start(_scrolled(self.details, 260), True, True, 0)
        self.buttons = {}
        grid = Gtk.Grid(column_spacing=6, row_spacing=6, column_homogeneous=True)
        for i, (ident, text) in enumerate(self.ACTIONS):
            button = _button(esc(text), lambda _b, ident=ident: self.act(ident))
            self.buttons[ident] = button
            grid.attach(button, i % 2, i // 2, 1, 1)
        right.pack_start(grid, False, False, 0)
        right.set_size_request(380, -1)
        paned.pack2(right, False, False)
        paned.set_position(820)
        return paned

    def _proposals_page(self):
        paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        self.proposal_store = Gtk.ListStore(*([str] * (1 + len(gm.PROPOSAL_COLUMNS))))
        view = Gtk.TreeView(model=self.proposal_store)
        for i, (key, heading) in enumerate(gm.PROPOSAL_COLUMNS):
            _column(view, esc(heading), i + 1, expand=(key == "title"), clip=(key == "title"))
        _named(view, esc("proposals"))
        view.get_selection().connect("changed", self._on_proposal_select)
        self.proposal_view = view
        paned.pack1(_scrolled(view), True, False)

        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for side in ("start", "end", "top", "bottom"):
            getattr(right, f"set_margin_{side}")(8)
        self.proposal_note = _label(esc(self.pane.note(None)), wrap=True)
        _named(self.proposal_note, esc("proposal status"))
        right.pack_start(self.proposal_note, False, False, 0)
        self.proposal_details = Gtk.Grid(column_spacing=12, row_spacing=4)
        right.pack_start(_scrolled(self.proposal_details, 160), True, True, 0)
        # Why accepting needs the second tick, in red, and the tick that gives it.
        # The reasons scroll past a fifth of the screen, so the tick and the
        # buttons under them never leave it.
        self.proposal_warning = _label(esc(""), wrap=True, selectable=True)
        self.proposal_warning.get_style_context().add_class("qmcp-FAILED")
        _named(self.proposal_warning, esc("second tick reasons"))
        right.pack_start(_bounded(self.proposal_warning, _screen_room(None, 0) // 5), False, False, 0)
        self.proposal_tick = _check(esc("I have read these reasons"))
        _named(self.proposal_tick, esc("second tick"))
        self.proposal_tick.set_no_show_all(True)
        self.proposal_tick.set_visible(False)
        self.proposal_tick.connect("toggled", lambda *_: self._sync())
        right.pack_start(self.proposal_tick, False, False, 0)
        bar = Gtk.Box(spacing=6, homogeneous=True)
        self.proposal_buttons = {}
        for ident, text in (("accept_proposal", "Accept..."), ("reject_proposal", "Reject..."),
                            ("close_proposal", "Close...")):
            button = _button(esc(text), lambda _b, ident=ident: self.act(ident))
            self.proposal_buttons[ident] = button
            bar.pack_start(button, True, True, 0)
        right.pack_start(bar, False, False, 0)
        right.set_size_request(420, -1)
        paned.pack2(right, False, False)
        paned.set_position(780)
        return paned

    def _gateways_page(self):
        """The enrolled gateways: a list and the selection's every field. A
        separate tab, not a group in the tree: a gateway's qube is usually
        outside AI space. Enrolling is a tag set in dom0, so there is no
        button here."""
        paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        self.gateway_store = Gtk.ListStore(*([str] * (1 + len(gm.GATEWAY_COLUMNS))))
        view = Gtk.TreeView(model=self.gateway_store)
        for i, (key, heading) in enumerate(gm.GATEWAY_COLUMNS):
            _column(view, esc(heading), i + 1, expand=(key == "notes"),
                    wrap=(360 if key == "notes" else 0))
        _named(view, esc("gateways"))
        view.get_selection().connect("changed", self._on_gateway_select)
        self.gateway_view = view
        paned.pack1(_scrolled(view), True, False)

        right = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for side in ("start", "end", "top", "bottom"):
            getattr(right, f"set_margin_{side}")(8)
        self.gateway_note = _label(esc(gm.gateways_note(None)), wrap=True)
        _named(self.gateway_note, esc("enrolled gateways status"))
        right.pack_start(self.gateway_note, False, False, 0)
        self.gateway_details = Gtk.Grid(column_spacing=12, row_spacing=4)
        right.pack_start(_scrolled(self.gateway_details, 260), True, True, 0)
        # What to know about the selected gateway, beside its fields.
        self.gateway_warning = _label(esc(""), wrap=True, selectable=True)
        self.gateway_warning.get_style_context().add_class("qmcp-note")
        _named(self.gateway_warning, esc("gateway notes"))
        right.pack_start(self.gateway_warning, False, False, 0)
        right.set_size_request(420, -1)
        paned.pack2(right, False, False)
        paned.set_position(780)
        return paned

    def _check_page(self):
        """The check's findings, failures first, and the change they ask for
        after a restore: accepting every qube held for review ("restored
        qubes")."""
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        for side in ("start", "end", "top", "bottom"):
            getattr(box, f"set_margin_{side}")(6)
        bar = Gtk.Box(spacing=8)
        self.check_buttons = {}
        for ident, text in self.CHECK_ACTIONS:
            button = _button(esc(text), lambda _b, ident=ident: self.act(ident))
            self.check_buttons[ident] = button
            bar.pack_start(button, False, False, 0)
        box.pack_start(bar, False, False, 0)
        self.check_store = Gtk.ListStore(*([str] * 4))
        view = Gtk.TreeView(model=self.check_store)
        for i, (_, heading) in enumerate(gm.CHECK_FIELDS):
            _column(view, esc(heading), i + 1, expand=(i == 2), wrap=(700 if i == 2 else 0))
        _named(view, esc("check findings"))
        self.check_view = view
        box.pack_start(_scrolled(view), True, True, 0)
        return box

    def _audit_page(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        for side in ("start", "end", "top", "bottom"):
            getattr(box, f"set_margin_{side}")(6)
        bar = Gtk.Box(spacing=8)
        self.rotate_button = _button(esc("Rotate..."), lambda *_: self.act("rotate"))
        bar.pack_start(self.rotate_button, False, False, 0)
        self.audit_label = _label(esc(f"The install's audit log: calls from the hub and the leads "
                                      f"to qmcp's state-changing services, every command of "
                                      f"yours that changes something (caller operator) and "
                                      f"what qmcp's own passes did, newest first: the last "
                                      f"{gm.AUDIT_TAIL} lines of every caller, or of the one "
                                      f"chosen below."), wrap=True)
        _named(self.audit_label, esc("what the audit log holds"))
        bar.pack_start(self.audit_label, True, True, 0)
        box.pack_start(bar, False, False, 0)
        # Whose lines: every caller's last lines, or one caller's, so a busy
        # hub never pushes the operator's or the gate's lines off the tab.
        who = Gtk.Box(spacing=8)
        who.pack_start(_label(esc("Caller")), False, False, 0)
        self.audit_caller_combo = Gtk.ComboBoxText()
        _fill(self.audit_caller_combo, [("", esc("every caller"))])
        self.audit_caller_combo.set_active_id("")
        self._audit_callers = []
        self.audit_caller_combo.connect("changed", self._on_audit_caller)
        _named(self.audit_caller_combo, esc("audit caller"))
        who.pack_start(self.audit_caller_combo, False, False, 0)
        # What a chooser read that failed says, until a read succeeds.
        self.audit_note = _label(esc(""), wrap=True)
        _named(self.audit_note, esc("audit caller note"))
        who.pack_start(self.audit_note, True, True, 0)
        box.pack_start(who, False, False, 0)
        # The gauge: the log and its files, the free space against the floor
        # and each principal's budget today (`audit status --json`).
        self.audit_gauge = Gtk.Grid(column_spacing=12, row_spacing=4)
        _named(self.audit_gauge, esc("audit gauge"))
        box.pack_start(self.audit_gauge, False, False, 0)
        self.audit_store = Gtk.ListStore(*([str] * (1 + len(gm.AUDIT_FIELDS))))
        view = Gtk.TreeView(model=self.audit_store)
        for i, (key, heading) in enumerate(gm.AUDIT_FIELDS):
            _column(view, esc(heading), i + 1, expand=(key == "args"), clip=(key == "args"))
        _named(view, esc("audit lines"))
        view.get_selection().connect("changed", self._on_audit_select)
        self.audit_view = view
        paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        paned.pack1(_scrolled(view), True, False)
        self.audit_detail = _text_view()
        _named(self.audit_detail, esc("audit line in full"))
        paned.pack2(_scrolled(self.audit_detail, 120), False, False)
        paned.set_position(430)
        box.pack_start(paned, True, True, 0)
        return box

    def _settings_page(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        bar = Gtk.Box(spacing=8)
        for side in ("start", "end", "top"):
            getattr(bar, f"set_margin_{side}")(12)
        self.settings_buttons = {}
        for ident, text in self.SETTINGS_ACTIONS:
            button = _button(esc(text), lambda _b, ident=ident: self.act(ident))
            self.settings_buttons[ident] = button
            bar.pack_start(button, False, False, 0)
        box.pack_start(bar, False, False, 0)
        self.settings_grid = Gtk.Grid(column_spacing=16, row_spacing=6)
        for side in ("start", "end", "top", "bottom"):
            getattr(self.settings_grid, f"set_margin_{side}")(12)
        # No sideways scroll: a long value (the mode's) wraps at the window's
        # width, where a reader sees all of it.
        sw = _scrolled(self.settings_grid)
        sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.settings_scroll = sw
        box.pack_start(sw, True, True, 0)
        return box

    # ------------------------------------------------------------------ reads
    def refresh(self):
        # Whatever this refresh will show, the selected proposal's last show may
        # predate it (an accept that just ran, a lead changed): its buttons stay
        # off until it is read again. So may the selected lead's firewall.
        self.pane.stale()
        self.fw_pane.stale()
        self.fresh = False
        self._render_proposal()
        self._render_details()
        if self.pending:
            self.again = True
            return
        self.pending = len(gm.READS)
        self.spinner.start()
        self.reads = {}
        self._start_reads(gm.FIRST_READS)

    def _offered(self, caller):
        """`caller` if the chooser still offers it, else None (every caller)."""
        return caller if caller in self._audit_callers else None

    def _read_argv(self, name):
        if name == "audit":
            self._audit_read_for = self.audit_caller
            return gm.audit_tail(self.audit_caller)
        return gm.READS[name]

    def _set_caller_combo(self, caller):
        """Show `caller` in the chooser without reading anything."""
        self.audit_caller_combo.handler_block_by_func(self._on_audit_caller)
        self.audit_caller_combo.set_active_id(caller or "")
        self.audit_caller_combo.handler_unblock_by_func(self._on_audit_caller)

    def _on_audit_caller(self, combo):
        """Read the audit lines again for the caller chosen; nothing else."""
        self.audit_caller = combo.get_active_id() or None
        self._read_audit_for(self.audit_caller)

    def _read_audit_for(self, caller):
        def done(result):
            if caller != self.audit_caller:
                return                  # another caller was chosen meanwhile
            try:
                rows = gm.parse_audit(result) if result.rc == 0 else None
            except Exception:
                rows = None
            if rows is None:
                # The rows on show stay, under the caller they were read for,
                # when the chooser still offers it; else none is shown under
                # a name it no longer offers.
                back = self._offered(self.audit_rows_caller)
                if back != self.audit_rows_caller:
                    # No lines of a caller the chooser offers are on show:
                    # none, and said as not read, never as an empty log.
                    self.audit_rows, self.audit_rows_caller = [], back
                    self.audit_unread = True
                    self._render_audit()
                self.audit_caller = back
                self._set_caller_combo(back)
                when = (f", read at {time.strftime('%H:%M:%S', time.localtime(self.audit_rows_at))}"
                        if self.audit_rows_at and self.audit_rows else "")
                _set(self.audit_note, esc(f"the lines of {caller or 'every caller'} could not "
                                          f"be read; " + ("no lines are on show"
                                                          if self.audit_unread else
                                                          f"the lines on show are "
                                                          f"{back or 'every caller'}'s{when}")))
                return
            self.audit_rows, self.audit_rows_caller = rows, caller
            self.audit_rows_at, self.audit_unread = time.time(), False
            _set(self.audit_note, esc(""))
            self._render_audit()
        self.runner.run(gm.audit_tail(caller), done, timeout=READ_TIMEOUT_S, kill=True)

    def _render_audit(self):
        self.audit_store.clear()
        for i, rec in reversed(list(enumerate(self.audit_rows))):
            _list_append(self.audit_store, str(i), gm.audit_cells(rec))
        if self.audit_unread:
            _set_lines(self.audit_detail, esc_lines(
                "The audit lines could not be read, so none are shown: Refresh."))
            return
        _set_lines(self.audit_detail, esc_lines(gm.audit_hint(
            self.audit_rows, self.audit_status if self.audit_status_read else None,
            self.audit_rows_caller)))

    def _start_reads(self, names):
        for name in names:
            self.runner.run(self._read_argv(name),
                            lambda result, name=name: self._read_done(name, result),
                            timeout=READ_TIMEOUT_S, kill=name not in gm.ACTING_READS)

    def _read_done(self, name, result):
        """One read answered. Once the first ones have (the restore check,
        which acts), the others start, so they read the fleet as it left it."""
        self.reads[name] = result
        self.pending -= 1
        if name in gm.FIRST_READS:
            if all(n in self.reads for n in gm.FIRST_READS):
                self._start_reads([n for n in gm.READS if n not in gm.FIRST_READS])
            return
        if self.pending:
            return
        self._absorb()
        self._render()
        if not self.busy:
            self.spinner.stop()
        if self.again:
            self.again = False
            self.refresh()

    def _absorb(self):
        """Take the qubes, records, proposals, gateways, audit lines, settings
        and restored rows of a refresh together, or not at all. Once a refresh has read
        everything, a later one with a failed read keeps those from the last
        complete one (never fresh qubes judged against old records, nor fresh
        records against old gateways) and turns changes off.
        The light and the Check tab always show this refresh's check, which
        judges the fleet by itself, or UNKNOWN if it did not answer. Before the
        first complete refresh, what was read is shown, and nothing that needs
        the records is judged until they are read."""
        self.errors = {}

        def parsed(name, parse, kind):
            result = self.reads.get(name)
            try:
                if result is None:
                    raise gm.ReadError(f"{name}: no answer")
                value = parse(result)
                if not isinstance(value, kind):
                    raise gm.ReadError(f"{name}: unexpected answer")
                if name == "check" and gm.light(value) == "UNKNOWN":
                    raise gm.ReadError("check: no result")
                return value
            except gm.ReadError as e:
                self.errors[name] = str(e)
                return None
        fleet = parsed("fleet", gm.parse_json, list)
        rows = parsed("projects", gm.parse_json, list)
        settings = parsed("settings", gm.parse_json, dict)
        check = parsed("check", gm.parse_json, dict)
        audit_rows = parsed("audit", gm.parse_audit, list)
        audit_status = parsed("audit_status", gm.parse_json, dict)
        proposal_rows = parsed("proposals", gm.parse_json, list)
        gateways = parsed("gateways", gm.parse_json, list)
        # The restore check's own answer is not shown: what it held is in the
        # reads after it. A failed run still makes the refresh incomplete.
        parsed("gate", gm.parse_gate, dict)
        restored = parsed("restored", gm.parse_restored, list)
        self.check_doc = check            # a light from a failed read would be a guess
        self.complete = not self.errors
        if self.view_time is not None and not self.complete:
            return                        # keep the last complete view, whole
        if fleet is not None:
            self.fleet = fleet
            self.fleet_read = True
        if rows is not None:
            self.project_rows = rows
            self.records_read = True
            self.records = {r["slot"]: r for r in rows
                            if isinstance(r, dict) and isinstance(r.get("slot"), str)}
        if settings is not None:
            self.settings = settings
            self.settings_read = True
        if audit_rows is not None:
            if self._audit_read_for == self.audit_caller:
                self.audit_rows, self.audit_rows_caller = audit_rows, self._audit_read_for
                self.audit_rows_at, self.audit_unread = time.time(), False
                _set(self.audit_note, esc(""))
            # Else it was read for a caller since changed: every change of the
            # chooser starts that caller's own read, which stands.
        if audit_status is not None:
            self.audit_status = audit_status
            self.audit_status_read = True
        if proposal_rows is not None:
            self.proposal_rows = proposal_rows
            self.proposals_read = True
        if gateways is not None:
            self.gateways = gateways
            self.gateways_read = True
        if restored is not None:
            self.restored_rows = restored
            self.restored_read = True
        if self.complete:
            self.view_time = time.strftime("%H:%M:%S")
            self.fresh = True
            self.view_gen += 1

    def _render(self):
        selected = self.selected
        # While the tree is rebuilt the selection comes and goes: that is no
        # new selection, so the lead's firewall is read once, after it.
        self._tree_filling = True
        try:
            self.store.clear()
            self.nodes = {}
            tree = gm.build_tree(self.fleet if self.fleet_read else None,
                                 self.project_rows if self.records_read else None,
                                 self.settings if self.settings_read else None,
                                 self.restored_view())

            def add(parent, nodes):
                for node in nodes:
                    it = _tree_append(self.store, parent, node.key, node.cells)
                    self.nodes[node.key] = node
                    add(it, node.children)
            add(None, tree)
            self.tree.expand_all()
            self._reselect(selected)
        finally:
            self._tree_filling = False
        self._read_firewall(gm.firewall_key(self.node(), self.records))
        self._render_details()

        self.check_store.clear()
        for i, cells in enumerate(gm.check_rows(self.check_doc)):
            _list_append(self.check_store, str(i), cells)
        result = gm.light(self.check_doc)
        ctx = self.light.get_style_context()
        for name in LIGHTS:
            ctx.remove_class(f"qmcp-{name}")
        ctx.add_class(f"qmcp-{result}")
        _set(self.light, esc(gm.light_text(self.check_doc)))
        if self.check_doc is not None:
            _set(self.checked, esc("checked " + time.strftime("%H:%M:%S")))
        else:
            _set(self.checked, esc("the check did not answer"))

        callers = gm.audit_callers(self.settings, self.project_rows)
        if callers != self._audit_callers:
            # The hub and the leads change: rebuilt, the choice kept when it
            # still names a caller (else every caller, read again below).
            self._audit_callers = callers
            keep = self.audit_caller if self.audit_caller in callers else ""
            self.audit_caller_combo.handler_block_by_func(self._on_audit_caller)
            _fill(self.audit_caller_combo,
                  [("", esc("every caller"))] + [(c, esc(c)) for c in callers])
            self.audit_caller_combo.set_active_id(keep)
            self.audit_caller_combo.handler_unblock_by_func(self._on_audit_caller)
            if self.audit_caller is not None and self.audit_caller not in callers:
                # The chosen caller is gone (a lead removed): every caller's
                # lines, read now, never a filter the chooser no longer shows.
                self.audit_caller = None
                self._read_audit_for(None)
        self._render_audit()
        _clear(self.audit_gauge)
        for i, (heading, text, fraction) in enumerate(gm.audit_gauge(
                self.audit_status if self.audit_status_read else None)):
            self.audit_gauge.attach(_label(esc(heading)), 0, i, 1, 1)
            if fraction is not None:
                level = _level(fraction)
                _named(level, esc(heading))
                self.audit_gauge.attach(level, 1, i, 1, 1)
            value = _label(esc(text), wrap=True, selectable=True)
            value.set_hexpand(True)
            self.audit_gauge.attach(value, 2, i, 1, 1)
        self.audit_gauge.show_all()

        _clear(self.settings_grid)
        for i, (heading, text) in enumerate(gm.settings_rows(self.settings if self.settings_read
                                                             else None)):
            self.settings_grid.attach(_label(esc(heading)), 0, i, 1, 1)
            value = _label(text, wrap=True, selectable=True)
            value.set_hexpand(True)
            self.settings_grid.attach(value, 1, i, 1, 1)
        n = len(gm.SETTINGS_FIELDS)
        self.settings_grid.attach(_label(esc(gm.SETTINGS_NOTE), wrap=True), 0, n, 2, 1)
        self.settings_grid.show_all()
        self._render_proposals()
        self._render_gateways()

        if self.errors:
            shown = (f"Showing the qubes and records read at {self.view_time}. "
                     if self.view_time else "")
            # What is off goes first: the bar cuts a long line, and the
            # failure's own text can be long.
            _set(self.status, esc(STATUS_OFF + " Could not read: " + "; ".join(self.errors.values()) + ". "
                                  + shown))
        elif not self.busy:
            _set(self.status, esc("Up to date"))
        self._sync()

    def _reselect(self, key):
        if key is None:
            return

        def visit(model, path, it):
            if model[it][0] == key:
                self.tree.get_selection().select_iter(it)
                return True
            return False
        self.store.foreach(visit)

    def node(self):
        return self.nodes.get(self.selected)

    def _on_select(self, selection):
        model, it = selection.get_selected()
        self.selected = model[it][0] if it is not None else None
        if not self._tree_filling:
            self._read_firewall(gm.firewall_key(self.node(), self.records))
        self._render_details()
        self._sync()

    def _render_details(self):
        """The selection's every field; under a project's, or its lead's, the
        lead's firewall as its last read gave it."""
        _clear(self.details)
        node = self.node()
        if node is None:
            return
        rows = gm.details(node, self.project_rows, self.fleet, self.restored_view())
        rows += gm.firewall_section(self.fw_pane, gm.firewall_key(node, self.records), self.fleet)
        for i, (heading, text) in enumerate(rows):
            self.details.attach(_label(esc(heading)), 0, i, 1, 1)
            value = _label(text, selectable=True, wrap=True)
            _named(value, esc(heading))
            self.details.attach(value, 1, i, 1, 1)
        self.details.show_all()

    def _read_firewall(self, key):
        """Read the lead firewall of the selected project, or of the project
        whose lead is selected, as the user. Until it answers, its changes
        are off; `key` None clears it."""
        seq = self.fw_pane.select(key)
        if seq is not None:
            self.runner.run(gm.show_lead_firewall(key),
                            lambda result, seq=seq: self._firewall_read(seq, result),
                            timeout=READ_TIMEOUT_S)

    def _firewall_read(self, seq, result):
        if self.fw_pane.answer(seq, result, time.strftime("%H:%M:%S")):
            self._render_details()
            self._sync()

    def gateway_row(self):
        """The selected gateway's row, from the enrolled gateways on show."""
        return next((r for r in gm.gateway_list(self.gateways)
                     if r["name"] == self.gateway_selected), None)

    def _render_gateways(self):
        rows = gm.gateway_list(self.gateways)
        name = self.gateway_selected
        self._gateways_filling = True
        try:
            self.gateway_store.clear()
            for row in rows:
                it = _list_append(self.gateway_store, row["name"], gm.gateway_cells(row))
                if row["name"] == name:
                    self.gateway_view.get_selection().select_iter(it)
        finally:
            self._gateways_filling = False
        if not any(r["name"] == name for r in rows):
            self.gateway_selected = None
        _set(self.gateway_note, esc(gm.gateways_note(self.gateways if self.gateways_read
                                                     else None)))
        self._render_gateway()

    def _on_gateway_select(self, selection):
        if self._gateways_filling:
            return
        model, it = selection.get_selected()
        self.gateway_selected = model[it][0] if it is not None else None
        self._render_gateway()

    def _render_gateway(self):
        _clear(self.gateway_details)
        row = self.gateway_row()
        for i, (heading, text) in enumerate(gm.gateway_details(row)):
            self.gateway_details.attach(_label(esc(heading)), 0, i, 1, 1)
            value = _label(text, selectable=True, wrap=True)
            _named(value, esc(heading))
            self.gateway_details.attach(value, 1, i, 1, 1)
        self.gateway_details.show_all()
        _set(self.gateway_warning, esc("; ".join(gm.gateway_notes(row)) if row else ""))
        self._sync()

    def restored_view(self):
        """The rows of `restored list` on show; None when it was never read."""
        return self.restored_rows if self.restored_read else None

    def fleet_row(self, name):
        """The `list` row of `name` on show, or None."""
        return next((r for r in self.fleet if isinstance(r, dict) and r.get("name") == name),
                    None) if name else None

    def _on_audit_select(self, selection):
        model, it = selection.get_selected()
        if it is None:
            return
        index = int(model[it][0])
        if 0 <= index < len(self.audit_rows):
            _set_lines(self.audit_detail, gm.audit_detail(self.audit_rows[index]))

    def _render_proposals(self):
        """The list and the tab's count, from the view on show. The selected
        proposal is read again, so its pane is never older than the list."""
        rows = gm.proposal_rows(self.proposal_rows)
        pid = self.pane.pid
        self._filling = True
        try:
            self.proposal_store.clear()
            for row in rows:
                it = _list_append(self.proposal_store, str(row["id"]), gm.proposal_cells(row))
                if row["id"] == pid:
                    self.proposal_view.get_selection().select_iter(it)
        finally:
            self._filling = False
        _set(self.proposals_tab, esc(gm.proposals_tab(self.proposal_rows if self.proposals_read
                                                      else None)))
        self._read_proposal(pid if any(r["id"] == pid for r in rows) else None)

    def _on_proposal_select(self, selection):
        if self._filling:
            return
        model, it = selection.get_selected()
        self._read_proposal(int(model[it][0]) if it is not None else None)

    def _read_proposal(self, pid):
        """Read the selected proposal with `qmcp proposal show`, as the user.
        Until it answers, Accept and Reject are off."""
        seq = self.pane.select(pid)
        self._render_proposal()
        if seq is not None:
            self.runner.run(gm.show_proposal(pid),
                            lambda result, seq=seq: self._shown(seq, result),
                            timeout=READ_TIMEOUT_S)

    def _shown(self, seq, result):
        if self.pane.answer(seq, result, time.strftime("%H:%M:%S")):
            self._render_proposal()

    def _render_proposal(self):
        """Every field of the selected proposal's last show; the reasons it
        needs the second tick, in red, and the tick, which answers exactly
        those reasons for exactly that stored proposal."""
        pane = self.pane
        _clear(self.proposal_details)
        for i, (heading, text) in enumerate(gm.proposal_details(pane.doc)):
            self.proposal_details.attach(_label(esc(heading)), 0, i, 1, 1)
            value = _label(text, selectable=True, wrap=True)
            _named(value, esc(heading))
            self.proposal_details.attach(value, 1, i, 1, 1)
        self.proposal_details.show_all()
        listed = bool(gm.proposal_rows(self.proposal_rows)) if self.proposals_read else None
        _set(self.proposal_note, esc(pane.note(listed)))
        _set(self.proposal_warning, gm.second_tick_text(pane.doc))
        key = gm.tick_key(pane.doc)
        if key != self._tick_key:
            self._tick_key = key
            self.proposal_tick.set_active(False)
        self.proposal_tick.set_visible(key is not None)
        self._sync()

    def changes_on(self) -> bool:
        """Every change is on: the last refresh read everything, none has
        started since, and no command runs."""
        return self.complete and self.fresh and not self.busy

    def _sync(self):
        writable = self.changes_on()
        available = (gm.actions(self.node(), self.records, self.fw_pane, self.fleet,
                                self.settings.get("hub"))
                     if not self.busy else set())
        if not writable:
            # A failed or running refresh turns off what grants or moves
            # authority; what only takes it away decides for itself and stays.
            available &= gm.LOWERING
        for ident, button in self.buttons.items():
            button.set_sensitive(ident in available)
        self.rotate_button.set_sensitive(writable)
        decide = self._deciding()
        for ident, button in self.proposal_buttons.items():
            button.set_sensitive(ident in decide)
        check = self._check_actions()
        for ident, button in self.check_buttons.items():
            button.set_sensitive(ident in check)
        for ident, button in self.settings_buttons.items():
            # Set up only while the settings read and name no hub: once set
            # up, the command refuses it, and the caps change in Edit settings.
            button.set_sensitive(writable and (ident != "set_up" or (
                self.settings_read and isinstance(self.settings, dict) and gm.setup_refusal(self.settings) is None)))

    def _check_actions(self) -> set:
        """What the Check tab allows now, while changes are on: Accept all held
        while any qube is held, as last read."""
        if not self.changes_on():
            return set()
        return {"accept_all_restored"} if gm.held_rows(self.restored_view()) else set()

    def _deciding(self) -> set:
        """What the Proposals tab allows now, buttons and forms alike: what the
        selected proposal's last show allows, with the tick as it is, while
        changes are on."""
        if not self.changes_on():
            return set()
        return self.pane.actions(self.proposal_tick.get_active())

    # ------------------------------------------------------------------ changes
    def _open(self, form, title, then=None, check=None, lowers=False):
        """`check`, asked at OK, returns why what the form was opened on no
        longer holds, or None; then the form refuses and nothing runs. Unless
        it `lowers` (it only takes authority away and its command decides for
        itself), a form refuses while a refresh runs or after one failed, and
        one without a `check` refuses once the window has read another view
        than the one it opened on."""
        opened = self.view_gen
        lowering = lowers

        def response(dialog, resp):
            lowers = lowering() if callable(lowering) else lowering
            if resp != Gtk.ResponseType.OK:
                dialog.destroy()
                return
            if self.busy:
                dialog.refuse("another command is running")
                return
            why = check() if check is not None else None
            if why:
                dialog.refuse(why)
                return
            if not lowers:
                if not (self.complete and self.fresh):
                    dialog.refuse("a refresh is running, or the last one failed: OK works "
                                  "again once one reads everything")
                    return
                if check is None and self.view_gen != opened:
                    # A form with no re-check of its own was built from the
                    # view it opened on, and that view is gone.
                    dialog.refuse("the window read the fleet again since this form opened: "
                                  "close it and open it again, so it shows the fleet as it is")
                    return
            try:
                argv = dialog.argv()
            except gm.FormError as e:
                dialog.refuse(str(e))
                return
            except Exception as e:
                dialog.refuse(f"the form cannot build a command ({type(e).__name__})")
                return
            dialog.destroy()
            self.write(title, argv, then, lowers=lowers)
        form.connect("response", response)
        self.last_form = form
        if self.show_forms:
            form.show_all()
        return form

    def write(self, title, argv, then=None, timeout=None, lowers=False):
        """Run one change, or the plan a change shows first; then report it
        and refresh, or hand the result to `then`. One at a time: reads may
        run beside it, another change may not. Only one that `lowers` runs
        on a view that is not fresh."""
        if self.busy or not (lowers or (self.complete and self.fresh)):
            return False
        self.busy = True
        self.running = shlex.join(argv)
        self._sync()
        self.spinner.start()
        _set(self.status, esc("Running: " + shlex.join(argv)))

        def done(result):
            self.busy = False
            if not self.pending:
                self.spinner.stop()
            _set(self.status, esc(f"Last: {shlex.join(argv)}  (status {result.rc})"))
            if then is not None:
                then(result)
            else:
                self.report(title, result)
                self.refresh()
            self._sync()
        self.runner.run(argv, done, timeout=timeout)
        return True

    def act(self, ident):
        node = self.node()
        key = gm.project_key(node) if node is not None else None
        hub = self.settings.get("hub")
        prefix = self.settings.get("name_prefix") or names.DEFAULT_NAME_PREFIX
        if ident == "new_project":
            form = ProjectForm(self, self.fleet, self.gateways, hub, prefix, self.project_rows)
            return self._open(form, "Create project", check=lambda: form.red_changed(self.fleet))
        if ident == "add_to_ai_space":
            sinks = [r.get("dump") for r in self.records.values() if r.get("dump")]
            return self._open(AddForm(self, self.fleet, hub, sinks), "Add to AI space")
        if ident == "rotate":
            status = self.audit_status if self.audit_status_read else None
            return self._open(ConfirmForm(
                self, "Rotate the audit log", "Rotate", gm.rotate_intro(status),
                gm.audit_rotate()), "Rotate the audit log")
        if ident in ProposalForm.KINDS:
            return self.decide(ident)
        if ident in self.FIREWALL_FORMS:
            return self.lead_firewall(ident)
        if ident in dict(self.CHECK_ACTIONS):
            return self.check_action(ident)
        if ident == "set_up":
            return self._open(SetupForm(self, self.settings), gm.setup_title())
        if ident == "edit_settings":
            return self._open(SettingsForm(self, self.settings, self.gateways, self.fleet),
                              "Edit settings")
        if node is None:
            return None
        if ident == "edit_project":
            return self._open(EditForm(self, self.fleet, self.gateways, node.data),
                              "Edit project")
        if ident == "change_lead":
            form = LeadForm(self, self.fleet, self.gateways, hub, node.data, prefix,
                            self.project_rows)
            return self._open(form, "Change lead", check=lambda: form.red_changed(self.fleet))
        if ident == "remove_lead":
            lead = node.data.get("lead")
            return self._open(ConfirmForm(
                self, f"Remove the lead of {key}", "Remove lead",
                gm.remove_lead_intro(node.data), gm.remove_lead(key),
                warning=f"{lead} will be removed, with everything in it. This cannot be undone."),
                "Remove lead")
        if ident == "add_dump":
            slot = gm.slot_of(node) or "p00"
            label = node.data.get("label")
            return self._open(DumpForm(self, key or slot, names.sink_name(label)), "Dump sink")
        if ident in ("delete_project", "finish_delete"):
            return self.delete(key)
        if node.kind != "qube":
            return None
        name = node.data.get("name")
        if ident == "move":
            return self._open(MoveForm(self, node.data, self.records), "Move")
        if ident == "revoke":
            form = RevokeForm(self, name, gm.revoke_note(node.data))
            # A revoke only takes authority away and runs on any view; one that
            # removes the qube cannot be undone, so it waits for a fresh one.
            return self._open(form, "Revoke", lowers=lambda: not form.remove.get_active())
        if ident in ("manage", "guard"):
            return self._open(ConfirmForm(self, f"{ident.capitalize()} {name}", ident.capitalize(),
                                          gm.role_intro(ident, node.data),
                                          gm.guard_qube(name) if ident == "guard"
                                          else gm.role(ident, name)),
                              ident.capitalize(), lowers=ident == "guard")
        if ident in ("accept_restored", "reject_restored"):
            return self.review(ident, name)
        return None

    def review(self, ident, name):
        """Accept or reject a qube that came back from a backup or a copy,
        through a form that shows the command, its row of `restored list`, and
        in red what accepting keeps or rejecting takes. At OK it runs only if
        the qube's hold and row read as when the form opened."""
        rows = self.restored_view()
        rec = gm.restored_row(rows, name)
        opened = gm.review_state(name, self.fleet, rows)
        if ident == "accept_restored":
            title = f"Accept {name}"
            form = ConfirmForm(self, title, "Accept", gm.accept_restored_intro(name, rec),
                               gm.restored_accept(name), warning=gm.accept_restored_red(rec))
        else:
            title = f"Reject {name}"
            form = ConfirmForm(self, title, "Reject", gm.reject_restored_intro(name),
                               gm.restored_reject(name), warning=gm.reject_restored_red(name, rec))
        # Reject only takes authority away: on while a refresh runs or failed.
        return self._open(form, title, check=lambda: gm.review_changed(
            opened, gm.review_state(name, self.fleet, self.restored_view())),
            lowers=ident == "reject_restored")

    def check_action(self, ident):
        """The Check tab's: accept every held qube, through a form that lists
        them as last read and runs only while the same ones are held."""
        if ident not in self._check_actions():
            return None
        rows = self.restored_view()
        opened = gm.held_state(rows)
        red = gm.accept_all_red(rows)
        form = ConfirmForm(self, "Accept every held qube", "Accept all",
                           esc_lines(gm.accept_all_intro(rows)),
                           gm.restored_accept(gm.held_names(rows)),
                           warning=esc_lines(red) if red else None)
        return self._open(form, "Accept every held qube",
                          check=lambda: gm.held_changed(opened, self.restored_view()))

    def delete(self, key, sink_removed=False):
        """Ask the command for its plan first (no --yes changes nothing), then
        show that plan as the confirmation. A plan refused because the dump
        sink is out of qmcp's sight is reported, and a form offers the plan
        again with --sink-removed: the operator's word that he removed it,
        which qmcp-mgmt cannot see."""
        return self.write(f"Delete project {key}", gm.delete_plan(key, sink_removed),
                          self._delete_planned(key, sink_removed), timeout=READ_TIMEOUT_S)

    def _delete_planned(self, key, sink_removed):
        title = f"Delete project {key}"

        def planned(result):
            plan = (result.out or "").strip()
            if "Re-run with --yes" not in plan:
                self.report(title, result)
                if not sink_removed and "--sink-removed" in (result.err or ""):
                    self._open(ConfirmForm(
                        self, "Forget a removed dump sink", "Show the plan",
                        "The dump sink is out of qmcp's sight. If you removed it in dom0, "
                        "the delete can forget it: OK shows that plan first, and changes "
                        "nothing.", gm.delete_plan(key, sink_removed=True),
                        warning="Only if you removed it. A sink that still exists keeps the "
                                "project's dump badge, and a new project in the slot would "
                                "copy into it without a dialog."),
                        "Forget a removed dump sink", then=self._delete_planned(key, True),
                        lowers=True)
                return
            plan = plan.replace("qmcp project delete: ", "").replace(" Re-run with --yes.", "")
            self._open(ConfirmForm(self, title, "Delete", esc_lines(plan),
                                   gm.delete_project(key, sink_removed),
                                   warning="Every qube this plan says it removes is removed, "
                                           "with everything in it, and so is any member made "
                                           "since. This cannot be undone."), title)
        return planned

    def decide(self, ident):
        """Accept, reject or close the selected proposal, through a form that
        shows the command first: only what its last show allows, and Accept
        with the tick given when the command asks for the second tick. At OK
        the form runs only if the show on display still allows it and is the
        same proposal, fingerprint and second tick as when it opened."""
        ticked = self.proposal_tick.get_active()
        if ident not in self._deciding():
            return None
        doc = self.pane.doc
        form = ProposalForm(self, doc, ident, ticked=(ident == "accept_proposal" and ticked
                                                      and gm.tick_key(doc) is not None))
        return self._open(form, ProposalForm.KINDS[ident][0].format(doc.get("id")),
                          check=lambda: gm.proposal_changed(doc, ident, self.pane,
                                                            self.proposal_tick.get_active()))

    def lead_firewall(self, ident):
        """Set the selected lead's model or rules, or accept its current
        rules, through a form made from the firewall view on show. At OK the
        form runs only if the view still allows it and reads the same."""
        key = gm.firewall_key(self.node(), self.records)
        if not self.changes_on() or ident not in self.fw_pane.actions(key, self.fleet):
            return None
        doc = self.fw_pane.doc
        form_class, title = self.FIREWALL_FORMS[ident]
        if form_class is ModelQubeForm:
            form = form_class(self, doc, self.fw_pane.read_at, self.fleet, self.settings.get("hub"))
            return self._open(form, title, check=lambda: (
                gm.firewall_changed(doc, ident, self.fw_pane, self.fleet)
                or form.red_changed(self.fleet)))
        return self._open(form_class(self, doc, self.fw_pane.read_at), title,
                          check=lambda: gm.firewall_changed(doc, ident, self.fw_pane, self.fleet))

    def closing(self, _win=None, _event=None) -> bool:
        """The window's close button. While a change runs, ask first: closing
        does not stop it, and its report would not be shown. True keeps the
        window open."""
        if not self.busy:
            return False
        ask = Gtk.Dialog(transient_for=self, modal=True, destroy_with_parent=True)
        _title(ask, esc("A command is still running"))
        _add_button(ask, esc("Keep the window open"), Gtk.ResponseType.CANCEL)
        _add_button(ask, esc("Close anyway"), Gtk.ResponseType.CLOSE)
        box = ask.get_content_area()
        box.set_spacing(6)
        for side in ("start", "end", "top", "bottom"):
            getattr(box, f"set_margin_{side}")(10)
        box.pack_start(_label(esc(self.running), wrap=True, selectable=True), False, False, 0)
        self.close_note = _label(esc(CLOSE_NOTE), wrap=True)
        box.pack_start(self.close_note, False, False, 0)
        self.last_ask = ask
        if not self.show_forms:
            return True
        ask.show_all()
        answer = ask.run()
        ask.destroy()
        return answer != Gtk.ResponseType.CLOSE

    def idle(self) -> bool:
        return not self.busy and not self.pending

    # ------------------------------------------------------------------ the report
    def _report_dialog(self, title, result):
        dialog = Gtk.Dialog(transient_for=self, modal=False, destroy_with_parent=True)
        _title(dialog, esc(f"{title}: {'done' if result.ok else 'FAILED'}"))
        dialog.set_default_size(720, 360)
        _add_button(dialog, esc("Close"), Gtk.ResponseType.CLOSE)
        dialog.connect("response", lambda d, _r: d.destroy())
        box = dialog.get_content_area()
        box.set_spacing(6)
        for side in ("start", "end", "top", "bottom"):
            getattr(box, f"set_margin_{side}")(10)
        box.pack_start(_label(esc("Ran:")), False, False, 0)
        box.pack_start(_label(gm.shown(result.argv), wrap=True, selectable=True), False, False, 0)
        box.pack_start(_label(esc(f"Exit status {result.rc}: {'ok' if result.ok else 'failed'}")),
                       False, False, 0)
        view = _text_view()
        _set_lines(view, esc_lines((result.out or "") + (result.err or "")))
        _named(view, esc("command output"))
        box.pack_start(_scrolled(view, 200), True, True, 0)
        dialog.show_all()
        return dialog


def main(argv=None) -> int:
    if os.geteuid() == 0:
        print(f"qmcp-gui: run it as your own user in {names.MGMT}, not root; it makes "
              "changes through qmcp, as that user", file=sys.stderr)
        return 2
    if not Gtk.init_check(sys.argv[:1])[0]:
        print("qmcp-gui: no display", file=sys.stderr)
        return 1
    win = Window()
    win.connect("delete-event", win.closing)
    win.connect("destroy", Gtk.main_quit)
    win.show_all()
    win.refresh()
    Gtk.main()
    return 0
