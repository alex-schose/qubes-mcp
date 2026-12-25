#!/bin/sh
# deploy/mgmt/install-in-template.sh -- install or update qubes-mcp in qmcp-mgmt-tpl
# (qmcp-mgmt-tpl-N for instance N; qmcp-mgmt-N is then its qmcp-mgmt).
#
# Run as root INSIDE qmcp-mgmt-tpl (never in dom0), from the unpacked release:
#   sh deploy/mgmt/install-in-template.sh
# Then shut the template down and restart qmcp-mgmt. Idempotent: it writes the
# same files again. Everything lands on the template's root, which every
# start of qmcp-mgmt takes fresh; qmcp's state is on qmcp-mgmt's /rw
# (bind-dirs, 50_qmcp.conf), so an update never touches it.
set -eu
unset PYTHONPATH PYTHONHOME PYTHONSTARTUP
SRC="$(cd "$(dirname "$0")/../.." && pwd)"
cd /    # no python3 below imports from where the operator stood
[ "$(id -u)" = 0 ] || { echo "install-in-template.sh: run as root in qmcp-mgmt-tpl" >&2; exit 1; }
[ -f "$SRC/mgmt/qmcp/services.py" ] || { echo "install-in-template.sh: not a qubes-mcp release: $SRC" >&2; exit 1; }
# No passwordless root (a minimal template's default): qmcp-mgmt runs
# everything as one user, and that user must not become root. Judged by what
# the user can do, so any template qualifies that does not let it.
if runuser -u user -- sudo -n true </dev/null >/dev/null 2>&1; then
    echo "install-in-template.sh: in this template the user becomes root with no password (sudo); build qmcp-mgmt-tpl from a minimal template, or remove passwordless root first (Debian: apt-get purge qubes-core-agent-passwordless-root; Fedora: dnf remove qubes-core-agent-passwordless-root), then run this again" >&2
    exit 1
fi
python3 -I -c 'import qubesadmin' 2>/dev/null || {
    echo "install-in-template.sh: python3-qubesadmin is missing: apt-get install python3-qubesadmin (from Qubes' repository), then run this again" >&2; exit 1; }
# The window needs GTK 3 through PyGObject, which a minimal template lacks. The
# qmcp command does not, so this only says so.
python3 -I -c 'import gi; gi.require_version("Gtk", "3.0")' 2>/dev/null || \
    echo "install-in-template.sh: note: the window (qmcp-gui) needs GTK: apt-get install python3-gi gir1.2-gtk-3.0; the qmcp command works without it" >&2
# A proposal's desktop notification needs a program to post it and an agent
# that answers the notification bus in the qube (Qubes' own). Best-effort in
# qmcp, so this only says so.
{ [ -x /usr/bin/notify-send ] || [ -x /usr/bin/gdbus ]; } && \
    [ -e /usr/lib/systemd/user/qubes-notification-agent.service ] || \
    echo "install-in-template.sh: note: proposals cannot notify you without libnotify-bin and qubes-notification-agent (apt-get install libnotify-bin qubes-notification-agent); the window still lists them" >&2

LIB=/usr/lib/qmcp
rm -rf "$LIB/qmcp.new"
install -d -m 0755 "$LIB" "$LIB/qmcp.new"
# A pre-release kept copies of in-qube services and its pyproject.toml here;
# nothing reads them now.
rm -rf "$LIB/template-rpc"
rm -f "$LIB/pyproject.toml"
install -m 0644 "$SRC"/mgmt/qmcp/*.py "$LIB/qmcp.new/"
# Two renames, so the library is whole at every moment but between them.
rm -rf "$LIB/qmcp.old"
[ ! -d "$LIB/qmcp" ] || mv "$LIB/qmcp" "$LIB/qmcp.old"
mv "$LIB/qmcp.new" "$LIB/qmcp"
rm -rf "$LIB/qmcp.old"
sed -n 's/^version = "\(.*\)"/\1/p' "$SRC/pyproject.toml" > "$LIB/VERSION"
chmod 0644 "$LIB/VERSION"    # whatever root's umask: the one user reads it (qmcp settings)
install -m 0755 "$SRC/mgmt/bin/qmcp" /usr/bin/qmcp
install -m 0755 "$SRC/mgmt/bin/qmcp-gui" /usr/bin/qmcp-gui
install -m 0755 "$SRC/mgmt/bin/qmcp-events" /usr/bin/qmcp-events
install -d -m 0755 "$LIB/share"
install -m 0644 "$SRC/policy/30-qmcp.policy" "$SRC/policy/instance.py" "$LIB/share/"

# The qrexec services: one shim under each name, run by qrexec as `user`.
SVCS="$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from qmcp.services import SERVICES; print(" ".join(sorted(SERVICES)))' "$LIB")"
[ -n "$SVCS" ] || { echo "install-in-template.sh: the library lists no services" >&2; exit 1; }
# A name a release no longer serves goes: only this release's names stay.
for f in /etc/qubes-rpc/qmcp.*; do
    [ -e "$f" ] || continue
    case " $SVCS " in *" ${f##*/} "*) ;; *) rm -f "$f" ;; esac
done
for svc in $SVCS; do
    install -m 0755 "$SRC/mgmt/rpc/qmcp-service" "/etc/qubes-rpc/$svc"
done

# qmcp's state, which bind-dirs keeps on qmcp-mgmt's /rw: made here too, so
# each path exists in the root bind-dirs binds over, owned by the one user.
install -d -m 0700 -o user -g user /etc/qmcp /var/lib/qmcp /var/lib/qmcp/proposals \
    /var/log/qmcp

M="$SRC/deploy/mgmt"
# bind-dirs reads /usr/lib/qubes-bind-dirs.d, the place for what a package
# installs (/etc/qubes-bind-dirs.d is the operator's, and a minimal template
# has neither directory).
install -d -m 0755 /usr/lib/qubes-bind-dirs.d
install -m 0644 "$M/50_qmcp.conf" /usr/lib/qubes-bind-dirs.d/50_qmcp.conf
install -m 0644 "$M/qmcp-tmpfiles.conf" /usr/lib/tmpfiles.d/qmcp.conf
install -m 0644 "$M/qubes-mcp.desktop" /usr/share/applications/qubes-mcp.desktop
UNITDIR=/usr/lib/systemd/system
UNITS="qmcp-pass.service qmcp-pass.timer qmcp-audit.service qmcp-audit.timer qmcp-events.service"
# stale-units:begin -- a qmcp-* unit an earlier release installed here and
# this one does not ship is disabled, then removed: left enabled, it would
# start at every boot of qmcp-mgmt and run code this release no longer has.
for f in "$UNITDIR"/qmcp-*.service "$UNITDIR"/qmcp-*.timer; do
    [ -e "$f" ] || continue
    u="${f##*/}"
    case " $UNITS " in
        *" $u "*) ;;
        *) systemctl disable "$u"
           rm -f "$f"
           echo "install-in-template.sh: removed $u, which this release does not ship" ;;
    esac
done
# stale-units:end
for u in $UNITS; do
    install -m 0644 "$M/$u" "$UNITDIR/$u"
done
systemctl daemon-reload
systemctl enable qmcp-pass.timer qmcp-audit.timer qmcp-events.service
echo "installed qubes-mcp $(sed -n 's/^version = "\(.*\)"/\1/p' "$SRC/pyproject.toml") in $(hostname): shut this template down, then restart its qmcp-mgmt"
