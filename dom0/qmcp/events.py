"""qmcp.events — qmcp-mgmt's one event daemon, on qubesd's admin.Events.

The restore check holds a qube that came back from a backup or a copy (its
`qmcp-id` label is missing or names another qube): qubesd tells qmcp-mgmt
when a qube appears or a tag changes, and the daemon runs `qmcp gate` at
once. Its timer stays as the floor: an event missed while the stream
reconnects costs at most an interval.

What arrives is what the policy lets qmcp-mgmt see: events of the qubes in
its scope and of the gateways the operator enrolled with its use tag, and
dom0's own with the empty argument only. A pass is never run twice at once: an event that
arrives during one marks the next, and a burst (a restore of many qubes)
costs one pass after it settles.
"""
from __future__ import annotations

import asyncio
import subprocess
import sys
import time

from qmcp import names

QMCP = "/usr/bin/qmcp"
#: Events after which a qube may need holding, or no longer does.
TRIGGERS = ("domain-add", "domain-tag-add", "domain-tag-delete",
            f"domain-feature-delete:{names.badge('id')}", f"domain-feature-set:{names.badge('id')}")
SETTLE_S = 2.0
PASS_TIMEOUT_S = 120
RETRY_S = (1, 2, 5, 10, 30)


def _matches(event: str, names) -> bool:
    return any(event == t or event.startswith(t + ":") for t in names)


def wanted(event: str) -> bool:
    return _matches(event, TRIGGERS)


class Passes:
    """Runs `run_pass` after an event has settled, never two at once."""

    def __init__(self, run_pass, settle: float = SETTLE_S, clock=time.monotonic):
        self.run_pass, self.settle, self.clock = run_pass, settle, clock
        self.due = None          # monotonic time a pass is due, or None
        self.running = False

    def poke(self) -> None:
        # The first event of a burst sets the time; later ones do not push it
        # on, so a steady stream of events cannot postpone the pass for ever.
        if self.due is None:
            self.due = self.clock() + self.settle

    async def loop(self) -> None:
        while True:
            if self.due is not None and self.clock() >= self.due and not self.running:
                self.due, self.running = None, True
                try:
                    await asyncio.get_running_loop().run_in_executor(None, self.run_pass)
                finally:
                    self.running = False
            await asyncio.sleep(0.2)


def _run(*args) -> int:
    try:
        return subprocess.run([QMCP, *args], timeout=PASS_TIMEOUT_S * 3,
                              stdout=subprocess.DEVNULL).returncode
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"qmcp-events: qmcp {' '.join(args)} did not run ({type(e).__name__})",
              file=sys.stderr)
        return 3


def run_pass() -> int:
    """`qmcp gate`, the same pass the timer runs, in its own process."""
    return _run("gate")


async def listen(app_factory, passes: Passes) -> None:
    """One connection to admin.Events, reconnected for ever; a pass after
    each (re)connect, since events may have been missed meanwhile."""
    import qubesadmin.events
    attempt = 0
    while True:
        try:
            app = app_factory()
            dispatcher = qubesadmin.events.EventsDispatcher(app)

            def handler(subject, event, **kwargs):
                nonlocal attempt
                attempt = 0         # the stream works: the next drop retries at once
                if wanted(event):
                    passes.poke()
            dispatcher.add_handler("*", handler)
            passes.poke()
            # qubesadmin reconnects inside by default, with no pass after it:
            # every reconnect comes back here instead.
            await dispatcher.listen_for_events(reconnect=False)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            print(f"qmcp-events: the event stream stopped ({type(e).__name__}); reconnecting",
                  file=sys.stderr)
        await asyncio.sleep(RETRY_S[min(attempt, len(RETRY_S) - 1)])
        attempt += 1


def main() -> int:
    from qmcp import core
    passes = Passes(run_pass)

    async def both():
        await asyncio.gather(listen(core.admin_app, passes), passes.loop())
    try:
        asyncio.run(both())
    except KeyboardInterrupt:
        return 0
    return 1
