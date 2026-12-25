"""qmcp.policyread: the byte check over policy.Get and the behaviour check
over policy.EvalSimple, against a fake qrexec client."""
import hashlib
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "dom0"))
from qmcp import names, policyread  # noqa: E402
from tests import test_policy_v2 as pv2  # noqa: E402

POLICY = pathlib.Path(__file__).resolve().parent.parent / "policy"


def get_reply(body: bytes) -> bytes:
    return b"sha256:" + hashlib.sha256(body).hexdigest().encode() + b"\n" + body


class Fake:
    """qrexec-client-vm: policy.Get answers `files`; EvalSimple answers with
    qrexec's own parser over the shipped file and the policy matrix's
    fixtures (an ask reads as allow, as EvalSimple answers it), unless
    `answers` overrides one (service, source, target)."""

    def __init__(self, files, answers=None):
        self.files, self.answers, self.calls = files, answers or {}, []

    def __call__(self, argv, data=b""):
        self.calls.append((argv[-1], data))
        svc = argv[-1]
        if svc.startswith("policy.Get+"):
            name = svc[len("policy.Get+"):]
            if name not in self.files:
                raise policyread.PolicyReadError(f"{svc}: refused or failed (exit 126)")
            return self.files[name]
        if svc.startswith("policy.EvalSimple+"):
            src, dst = data.decode().split("\0")
            service = svc[len("policy.EvalSimple+"):]
            if (service, src, dst) in self.answers:
                got = self.answers[(service, src, dst)]
            else:
                act, _ = pv2._decide(STOCK, service, src, dst)
                got = "allow" if act.split()[0] in ("allow", "ask") else "deny"
            return f"result={got}\n".encode()
        raise AssertionError(svc)


#: Qubes of the policy matrix's fixture fleet, one per role.
TAGS = {n: set(pv2.FLEET[n]["tags"]) for n in
        ("w-p01-a", "w-p02-a", "ai-work", "lead-p01", "ai-tpl-g", "w-p01-held", "sink3-p01",
         "ai-born")}
HUB, MGMT = pv2.HUB, pv2.MGMT
#: Our file with Qubes 4.3's own default files, as dom0 has them.
STOCK = pv2._load()


class PolicyRead(unittest.TestCase):
    def setUp(self):
        self.share = tempfile.mkdtemp()
        for name in ("30-qmcp.policy", "instance.py"):
            pathlib.Path(self.share, name).write_bytes((POLICY / name).read_bytes())
        # The installed file this instance reads back (the default's as it is,
        # another's rendered: tests/instance_run.py runs this as one).
        self.body = policyread.expected(names.INSTANCE, self.share)

    def find(self, fake, instance=names.INSTANCE):
        out = policyread.findings(HUB, MGMT, instance, TAGS, run=fake,
                                  share_dir=self.share)
        return {item: (status, detail) for status, item, detail in out}

    def test_the_shipped_file_answering_as_it_says_is_green(self):
        got = self.find(Fake({"30-qmcp": get_reply(self.body)}))
        self.assertEqual(got["policy file"][0], "pass")
        self.assertEqual(got["policy behaviour"][0], "pass", got["policy behaviour"])
        # The matrix's fleet has no model qube: those two claims alone go unasked.
        self.assertTrue(got["policy behaviour"][1].endswith(
            "not asked, no such qube now: a lead's connection to its slot's model qube, "
            "the hub's connection to a model qube"), got["policy behaviour"][1])

    def test_the_peer_template_and_mgmt_exec_claims_are_asked(self):
        fake = Fake({"30-qmcp": get_reply(self.body)})
        self.find(fake)
        asked = {(c[0], c[1]) for c in fake.calls}
        for svc, pair in (("admin.vm.Kill", b"ai-work\0w-p01-a"),
                          ("qubes.Filecopy", b"ai-work\0qmcp-mgmt-tpl"),
                          ("qubes.VMShell", b"qmcp-mgmt\0ai-work")):
            self.assertIn((f"policy.EvalSimple+{svc}", pair), asked)

    def test_a_file_that_lets_any_of_them_through_fails(self):
        for key, label, answer in ((("admin.vm.Kill", "ai-work", "w-p01-a"),
                                    "the Admin API from AI space onto a peer", "allow"),
                                   (("qubes.Filecopy", "ai-work", "qmcp-mgmt-tpl"),
                                    "AI space reaching qmcp-mgmt's template", "allow"),
                                   (("qubes.VMShell", MGMT, "ai-work"),
                                    "qmcp-mgmt's shell into AI space", "allow")):
            with self.subTest(label):
                got = self.find(Fake({"30-qmcp": get_reply(self.body)}, {key: answer}))
                self.assertEqual(got["policy behaviour"][0], "fail")
                self.assertIn(label, got["policy behaviour"][1])

    def test_the_birth_shell_and_out_of_scope_reads_are_asked_and_fail_when_allowed(self):
        fake = Fake({"30-qmcp": get_reply(self.body)})
        self.find(fake)
        asked = {(c[0], c[1]) for c in fake.calls}
        hub_pair = f"{MGMT}\0{HUB}".encode()
        for svc, pair in (("qubes.VMShell", f"{MGMT}\0ai-born".encode()),
                          ("admin.vm.List", hub_pair),
                          ("admin.vm.property.Get+netvm", hub_pair)):
            self.assertIn((f"policy.EvalSimple+{svc}", pair), asked)
        for key, label in (((("qubes.VMShell", MGMT, "ai-born")),
                            "qmcp-mgmt's shell into a qube it is still birthing"),
                           ((("admin.vm.List", MGMT, HUB)),
                            "qmcp-mgmt listing a qube outside its scope"),
                           ((("admin.vm.property.Get+netvm", MGMT, HUB)),
                            "qmcp-mgmt reading a qube outside its scope")):
            with self.subTest(label):
                got = self.find(Fake({"30-qmcp": get_reply(self.body)}, {key: "allow"}))
                self.assertEqual(got["policy behaviour"][0], "fail")
                self.assertIn(label, got["policy behaviour"][1])

    def test_the_lead_claims_are_asked_and_fail_when_answered_otherwise(self):
        by_role = policyread.roles(HUB, MGMT, TAGS)
        self.assertEqual((by_role["member"], by_role["foreign"]), ("w-p01-a", "w-p02-a"))
        for key, label, answer in ((("qubes.VMShell", "lead-p01", MGMT),
                                    "a lead's command in qmcp-mgmt", "allow"),
                                   (("qubes.VMShell", "lead-p01", "w-p01-a"),
                                    "a lead's command in its own member", "deny"),
                                   (("qubes.VMShell", "lead-p01", "w-p02-a"),
                                    "a lead's command in another slot's member", "allow"),
                                   (("admin.vm.firewall.Set", HUB, "lead-p01"),
                                    "the hub writing a lead's firewall", "allow")):
            with self.subTest(label):
                if names.INSTANCE:
                    label = label.replace("qmcp-mgmt", names.MGMT)
                got = self.find(Fake({"30-qmcp": get_reply(self.body)}, {key: answer}))
                self.assertEqual(got["policy behaviour"][0], "fail")
                self.assertIn(label, got["policy behaviour"][1])

    def test_the_copy_claims_are_asked_and_fail_when_allowed(self):
        by_role = policyread.roles(HUB, MGMT, TAGS)
        fin, grd = by_role["finished"], by_role["guarded"]
        fake = Fake({"30-qmcp": get_reply(self.body)})
        self.find(fake)
        asked = {(c[0], c[1]) for c in fake.calls}
        self.assertIn(("policy.EvalSimple+admin.vm.volume.CloneTo+private",
                       f"{MGMT}\0{fin}".encode()), asked)
        self.assertIn(("policy.EvalSimple+admin.vm.volume.CloneFrom+private",
                       f"{MGMT}\0{grd}".encode()), asked)
        for key, label in ((("admin.vm.volume.CloneTo+private", MGMT, fin),
                            "qmcp-mgmt copying a volume into a finished qube"),
                           (("admin.vm.volume.CloneFrom+private", MGMT, grd),
                            "qmcp-mgmt copying a guarded qube's private volume")):
            with self.subTest(label):
                if names.INSTANCE:
                    label = label.replace("qmcp-mgmt", names.MGMT)
                got = self.find(Fake({"30-qmcp": get_reply(self.body)}, {key: "allow"}))
                self.assertEqual(got["policy behaviour"][0], "fail")
                self.assertIn(label, got["policy behaviour"][1])

    def test_a_managed_qube_still_wearing_birth_is_not_finished(self):
        from qmcp import core
        tags = {"a-born": {core.UMBRELLA, core.BIRTH_TAG}, "b-done": {core.UMBRELLA}}
        self.assertEqual(policyread.roles(HUB, MGMT, tags)["finished"], "b-done")
        self.assertNotIn("finished", policyread.roles(HUB, MGMT, {"a-born": tags["a-born"]}))

    def test_no_member_or_foreign_qube_is_named_not_asked(self):
        tags = {k: v for k, v in TAGS.items() if k not in ("w-p01-a", "w-p02-a")}
        out = policyread.findings(HUB, MGMT, None, tags,
                                  run=Fake({"30-qmcp": get_reply(self.body)}),
                                  share_dir=self.share)
        detail = {i: d for _, i, d in out}["policy behaviour"]
        self.assertIn("a lead's command in its own member", detail.split("not asked")[1])
        self.assertIn("a lead's command in another slot's member", detail.split("not asked")[1])

    def test_a_hub_qmcp_mgmt_sees_is_no_outside_role(self):
        tags = dict(TAGS, **{HUB: {"qmcp-use"}})
        self.assertNotIn("outside", policyread.roles(HUB, MGMT, tags))
        self.assertEqual(policyread.roles(HUB, MGMT, TAGS)["outside"], HUB)

    def test_a_hub_file_that_does_not_read_is_an_error_not_a_guess(self):
        fake = Fake({"30-qmcp": get_reply(self.body)})
        out = policyread.findings(None, MGMT, names.INSTANCE, TAGS, run=fake, share_dir=self.share)
        got = {item: (status, detail) for status, item, detail in out}
        self.assertEqual(got["policy file"][0], "pass")      # the byte check still runs
        self.assertEqual(got["policy behaviour"][0], "error")
        self.assertIn("hub file does not read", got["policy behaviour"][1])
        self.assertFalse([c for c in fake.calls if c[0].startswith("policy.EvalSimple+")])

    def test_another_instance_asks_its_own_template(self):
        self.assertEqual(policyread.roles(HUB, "qmcp-mgmt-lab", {})["mgmt-tpl"],
                         "qmcp-mgmt-tpl-lab")

    def test_a_changed_file_fails(self):
        got = self.find(Fake({"30-qmcp": get_reply(self.body + b"* * @anyvm @anyvm allow\n")}))
        self.assertEqual(got["policy file"][0], "fail")

    def test_a_header_that_does_not_match_is_no_answer(self):
        bad = b"sha256:" + b"0" * 64 + b"\n" + self.body
        got = self.find(Fake({"30-qmcp": bad}))
        self.assertEqual(got["policy file"][0], "error")

    def test_an_earlier_file_deciding_a_claim_shows_as_a_wrong_answer(self):
        fake = Fake({"30-qmcp": get_reply(self.body)},
                    {("qubes.VMShell", "ai-work", HUB): "allow"})
        got = self.find(fake)
        self.assertEqual(got["policy behaviour"][0], "fail")
        self.assertIn("AI space running a command in the hub (ai-work -> mcp-control)",
                      got["policy behaviour"][1])

    def test_a_role_with_no_qube_is_named_not_asked(self):
        tags = {k: v for k, v in TAGS.items() if k != "w-p01-held"}
        out = policyread.findings(HUB, MGMT, None, tags,
                                  run=Fake({"30-qmcp": get_reply(self.body)}),
                                  share_dir=self.share)
        detail = {i: d for _, i, d in out}["policy behaviour"]
        self.assertIn("not asked, no such qube now: AI space reaching a held qube", detail)

    def test_qrexec_not_answering_is_an_error_never_a_pass(self):
        def dead(argv, data=b""):
            raise policyread.PolicyReadError("qrexec-client-vm: OSError")
        got = self.find(dead)
        self.assertEqual(got["policy file"][0], "error")
        self.assertEqual(got["policy behaviour"][0], "error")

    @unittest.skipIf(names.INSTANCE, "a default-instance test: as instance N it reads N's own file above")
    def test_another_instance_reads_its_own_file_rendered(self):
        sys.path.insert(0, str(POLICY))
        import instance
        mine = instance.render(self.body.decode(), "lab").encode()
        fake = Fake({"30-qmcp-lab": get_reply(mine)})
        got = self.find(fake, instance="lab")
        self.assertEqual(got["policy file"][0], "pass")
        self.assertIn("policy.Get+30-qmcp-lab", [c[0] for c in fake.calls])

    def test_a_dispvm_target_is_never_asked(self):
        with self.assertRaises(policyread.PolicyReadError):
            policyread.evaluate("qubes.VMShell", "ai-work", "@dispvm:ai-dvm", run=Fake({}))


if __name__ == "__main__":
    unittest.main()
