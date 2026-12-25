"""qmcp.events: which events start a pass, and that passes settle and never overlap."""
import asyncio
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "dom0"))
from qmcp import events  # noqa: E402


class Events(unittest.TestCase):
    def test_which_events_start_a_pass(self):
        for e in ("domain-add", "domain-tag-add:qmcp-quarantine", "domain-tag-delete:ai-managed",
                  "domain-feature-set:qmcp-id", "domain-feature-delete:qmcp-id"):
            self.assertTrue(events.wanted(e), e)
        for e in ("domain-start", "domain-feature-set:qmcp-idx", "property-set:netvm",
                  "domain-tag-addition"):
            self.assertFalse(events.wanted(e), e)

    def test_a_burst_costs_one_pass_and_passes_never_overlap(self):
        runs, live = [], []

        def run_pass():
            live.append(1)
            runs.append(len(live))
            import time
            time.sleep(0.3)
            live.pop()

        async def drive():
            p = events.Passes(run_pass, settle=0.1)
            task = asyncio.ensure_future(p.loop())
            for _ in range(20):                  # a restore of many qubes
                p.poke()
                await asyncio.sleep(0.01)
            await asyncio.sleep(0.5)
            p.poke()                             # one during the pass's aftermath
            await asyncio.sleep(0.2)
            p.poke()
            await asyncio.sleep(1.0)
            task.cancel()
        asyncio.run(drive())
        self.assertEqual(max(runs), 1)          # never two at once
        self.assertLessEqual(len(runs), 3)
        self.assertGreaterEqual(len(runs), 2)

    def test_a_steady_stream_does_not_postpone_the_pass(self):
        now = [0.0]
        p = events.Passes(lambda: 0, settle=2.0, clock=lambda: now[0])
        p.poke()
        for _ in range(10):                      # an event every second
            now[0] += 1.0
            p.poke()
        self.assertEqual(p.due, 2.0)             # the first event's time stands


class Listen(unittest.TestCase):
    """listen() against a dispatcher that connects, maybe delivers events,
    and returns: reconnects are its own, never qubesadmin's, and a stream that
    keeps failing backs off."""

    def run_listen(self, deliveries):
        import types
        calls, sleeps, pokes = [], [], []

        class Dispatcher:
            def __init__(self, app):
                self.handlers = []

            def add_handler(self, event, handler):
                self.handlers.append(handler)

            async def listen_for_events(self, vm=None, reconnect=True):
                calls.append(reconnect)
                for ev in deliveries[min(len(calls) - 1, len(deliveries) - 1)]:
                    for h in self.handlers:
                        h(None, ev)

        mod = types.ModuleType("qubesadmin.events")
        mod.EventsDispatcher = Dispatcher
        pkg = types.ModuleType("qubesadmin")
        pkg.events = mod
        saved = {k: sys.modules.get(k) for k in ("qubesadmin", "qubesadmin.events")}
        sys.modules.update({"qubesadmin": pkg, "qubesadmin.events": mod})

        class P:
            def poke(self):
                pokes.append(1)

        real_sleep = asyncio.sleep

        async def sleep(t):
            sleeps.append(t)
            if len(sleeps) >= 6:
                raise asyncio.CancelledError
            await real_sleep(0)
        try:
            events.asyncio.sleep = sleep
            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(events.listen(lambda: None, P()))
        finally:
            events.asyncio.sleep = real_sleep
            for k, v in saved.items():
                if v is None:
                    sys.modules.pop(k, None)
                else:
                    sys.modules[k] = v
        return calls, sleeps, pokes

    def test_qubesadmin_never_reconnects_by_itself(self):
        calls, _, _ = self.run_listen([[]])
        self.assertTrue(calls)
        self.assertEqual(set(calls), {False})

    def test_a_stream_that_keeps_failing_backs_off(self):
        _, sleeps, _ = self.run_listen([[]])
        self.assertEqual(sleeps, sorted(sleeps))
        self.assertGreater(sleeps[-1], sleeps[0])

    def test_a_stream_that_worked_retries_at_once(self):
        _, sleeps, _ = self.run_listen([["domain-add"]])
        self.assertEqual(set(sleeps), {events.RETRY_S[0]})


if __name__ == "__main__":
    unittest.main()
