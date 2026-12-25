"""A held project proxy is not woken through its clients.

qubesd starts a qube's network before the qube, so a proxy the restore check
holds would still start when one of its clients starts: by qrexec, which
starts the target of a call, or by hand. The restore check therefore holds the
clients too (to any depth), with the same hold and the same marker order, and
accepting the proxy lets go only of the clients held for it: one that waits for
review itself stays held. Every test runs under the enforcing policy gate.
"""
from __future__ import annotations

import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "mgmt"))
sys.path.insert(0, str(HERE))

from qmcp import core, restored  # noqa: E402
from policy_gate import PolicyGate  # noqa: E402
from test_audit1_v2 import mark_scope  # noqa: E402
from test_proxies import PX, ProxyBase  # noqa: E402

ANOTHER = "00000000-0000-0000-0000-00000000abcd"
SUB = "ai-osint-px2"


class HeldProxyClients(ProxyBase):

    def setUp(self):
        super().setUp()
        a = self.app
        a.domains["ai-osint-w1"]._props["netvm"] = a.domains[PX]
        # A restored proxy: its label names another qube.
        dict.__setitem__(a.domains[PX].features, core.ID_FEATURE, ANOTHER)
        mark_scope(a)
        self.gate = PolicyGate(a, mode="enforce").install()

    def tags(self, name):
        return self.app.domains._any(name).tags.raw()

    def test_a_held_proxy_holds_its_client_marker_first(self):
        held = restored.hold(self.app)
        self.assertIn(PX, held.held)
        self.assertEqual(held.clients, [("ai-osint-w1", PX)])
        self.assertLessEqual({core.QUARANTINE, core.HELD_MARKER}, self.tags("ai-osint-w1"))
        sets = [c.arg for c in self.gate.asked
                if c.method == "admin.vm.tag.Set" and c.target == "ai-osint-w1"]
        self.assertEqual(sets, [core.HELD_MARKER, core.QUARANTINE])
        # A qube on no network, and one on the router, are not held.
        self.assertNotIn(core.QUARANTINE, self.tags("ai-osint-w2"))
        self.assertNotIn(core.QUARANTINE, self.tags("ai-hubq"))
        self.assertEqual(self.gate.refused, [])

    def test_a_proxy_held_already_holds_a_client_put_on_it_later(self):
        restored.hold(self.app)
        a = self.app
        a.domains["ai-osint-w2"]._props["netvm"] = a.domains[PX]
        held = restored.hold(self.app)
        self.assertEqual(held.clients, [("ai-osint-w2", PX)])
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w2"))

    def test_a_client_of_a_client_is_held(self):
        a = self.app
        self.gate.app.policy_gate = None
        a.vm(SUB, template=a.domains["ai-debian-13"], netvm=a.domains[PX],
             provides_network=True, tags={"ai-managed", "mcp-ai", "qmcp-proj-p01", core.PROXY})
        a.domains["ai-osint-w2"]._props["netvm"] = a.domains[SUB]
        self.gate.install()
        held = restored.hold(self.app)
        self.assertEqual(sorted(n for n, _ in held.clients), sorted(["ai-osint-w1", "ai-osint-w2", SUB]))
        self.assertIn(("ai-osint-w2", SUB), held.clients)
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w2"))

    def test_a_client_whose_network_does_not_read_is_held(self):
        self.app.fail.add("get.netvm:ai-osint-w2")
        held = restored.hold(self.app)
        self.assertIn(("ai-osint-w2", "<unreadable>"), held.clients)
        self.assertTrue(any("ai-osint-w2" in u for u in held.unread), held.unread)
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w2"))

    def test_no_client_is_held_while_nothing_is_held(self):
        dict.__setitem__(self.app.domains._any(PX).features, core.ID_FEATURE,
                         str(self.app.domains._any(PX)._props["uuid"]))
        held = restored.hold(self.app)
        self.assertEqual((held.held, held.clients), ([], []))
        self.assertNotIn(core.QUARANTINE, self.tags("ai-osint-w1"))

    def test_the_held_client_refuses_a_start_and_every_call_into_it(self):
        restored.hold(self.app)
        r = self.lcall("qmcp.LifecycleAIManaged", {"name": "ai-osint-w1", "action": "start"})
        self.assertFalse(r.get("ok"), r)
        self.assertFalse(self.app.domains._any("ai-osint-w1").is_running())
        for src in ("mcp-control", "ai-osint-lead"):
            hub = PolicyGate(self.app, source=src, mode="record")
            self.assertEqual(hub.decide("qubes.VMShell", None, "ai-osint-w1"), "deny", src)

    def test_accepting_the_proxy_releases_only_the_clients_held_for_it(self):
        a = self.app
        self.gate.app.policy_gate = None
        # A restored client of its own: held for its own label, and stays held.
        a.vm("ai-osint-w3", template=a.domains["ai-debian-13"], netvm=a.domains[PX],
             tags={"ai-managed", "mcp-ai", "qmcp-proj-p01"})
        dict.__setitem__(a.domains["ai-osint-w3"].features, core.ID_FEATURE, ANOTHER)
        self.gate.install()
        held = restored.hold(a)
        self.assertIn("ai-osint-w3", held.held)
        self.assertIn("ai-osint-w1", [n for n, _ in held.clients])
        msg = restored.accept(a, PX)
        self.assertIn("released its clients held for it: ai-osint-w1", msg)
        self.assertIn("ai-osint-w3 (it waits for review itself)", msg)
        self.assertFalse({core.QUARANTINE, core.HELD_MARKER} & self.tags("ai-osint-w1"))
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w3"))
        self.assertNotIn(core.QUARANTINE, self.tags(PX))
        # The next pass holds neither again on the proxy's account.
        again = restored.hold(a)
        self.assertEqual(again.clients, [])
        self.assertNotIn(core.QUARANTINE, self.tags("ai-osint-w1"))
        self.assertEqual(self.gate.refused, [])

    def test_a_client_under_another_held_proxy_stays_held(self):
        a = self.app
        self.gate.app.policy_gate = None
        a.vm(SUB, template=a.domains["ai-debian-13"], netvm=a.domains[PX],
             provides_network=True, tags={"ai-managed", "mcp-ai", "qmcp-proj-p01", core.PROXY})
        dict.__setitem__(a.domains[SUB].features, core.ID_FEATURE, ANOTHER)
        a.domains["ai-osint-w2"]._props["netvm"] = a.domains[SUB]
        self.gate.install()
        restored.hold(a)
        msg = restored.accept(a, PX)
        self.assertIn(f"ai-osint-w2 ({SUB} above it is held)", msg)
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w2"))
        self.assertNotIn(core.QUARANTINE, self.tags("ai-osint-w1"))
        # Then the lower proxy's accept lets its client go.
        msg = restored.accept(a, SUB)
        self.assertIn("released its clients held for it: ai-osint-w2", msg)
        self.assertNotIn(core.QUARANTINE, self.tags("ai-osint-w2"))

    def test_a_client_whose_chain_does_not_read_stays_held(self):
        restored.hold(self.app)
        self.app.fail.add("get.netvm:ai-osint-w1")
        msg = restored.accept(self.app, PX)
        self.assertIn("still held: ai-osint-w1 (cannot read the network", msg)
        self.app.fail.discard("get.netvm:ai-osint-w1")
        self.assertIn(core.QUARANTINE, self.tags("ai-osint-w1"))


if __name__ == "__main__":
    unittest.main()
