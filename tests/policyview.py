"""dom0's policy as its policy daemon sees it, for the suites that ask where
updates go: qrexec's real parser over upstream 4.3's files, plus a
`50-config-updates.policy` the test writes, as Qubes' Global Config does."""
from __future__ import annotations

import pathlib
import shutil
import tempfile
import uuid

from qrexec.policy.parser import FilePolicy

HERE = pathlib.Path(__file__).resolve().parent
UPSTREAM = HERE / "data" / "upstream-policy-4.3"
WHONIX_LINES = ("qubes.UpdatesProxy * @tag:whonix-updatevm @default allow target=sys-whonix\n"
                "qubes.UpdatesProxy * @tag:whonix-updatevm @anyvm deny\n")


class Qrexec:
    """qmcp-mgmt's qrexec client, offline: `policy.Get +30-qmcp` answers the
    shipped file with its sha256 line, `policy.EvalSimple` answers with
    qrexec's real parser over upstream 4.3's files, our rulebook and
    `50-config-updates.policy` (Whonix's update lines plus `extra`), for the
    fleet as `app` holds it when asked (an ask reads as allow, as EvalSimple
    answers it, but deny when its target is @default), and `qubesdb-read /name` answers `mgmt`. `answers` overrides
    one (service, source, target)."""

    def __init__(self, app, extra="", updates_to=None, mgmt="qmcp-mgmt", answers=None):
        import hashlib
        self.app, self.mgmt, self.answers, self.calls = app, mgmt, dict(answers or {}), []
        from qmcp import names, policyread
        # This instance's installed file: the default's as it is, another's
        # rendered (tests/instance_run.py), beside the default's.
        default = (HERE.parent / "policy" / "30-qmcp.policy").read_bytes()
        body = policyread.expected(names.INSTANCE, str(HERE.parent / "policy"))
        self.get = b"sha256:" + hashlib.sha256(body).hexdigest().encode() + b"\n" + body
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="qmcp-policy-view-"))
        try:
            shutil.copytree(UPSTREAM, tmp, dirs_exist_ok=True)
            (tmp / "README.md").unlink(missing_ok=True)
            (tmp / "30-qmcp.policy").write_bytes(default)
            if names.INSTANCE:
                (tmp / f"{names.POLICY_FILE}.policy").write_bytes(body)
            lines = WHONIX_LINES + extra
            if updates_to:
                lines += (f"qubes.UpdatesProxy * @type:TemplateVM @default allow "
                          f"target={updates_to}\n")
            (tmp / "50-config-updates.policy").write_text(lines)
            self.policy = FilePolicy(policy_path=tmp)
        finally:
            shutil.rmtree(tmp)

    def __call__(self, argv, data=b""):
        from qrexec.exc import AccessDenied, RequestError
        from qrexec.policy.parser import Request
        from qmcp.policyread import PolicyReadError
        svc = argv[-1]
        self.calls.append((svc, data))
        if argv[0].endswith("qubesdb-read"):
            return (self.mgmt + "\n").encode()
        if svc == "policy.Get+30-qmcp":
            return self.get
        if not svc.startswith("policy.EvalSimple+"):
            raise PolicyReadError(f"{svc}: refused or failed (exit 126)")
        service, _, arg = svc[len("policy.EvalSimple+"):].partition("+")
        src, dst = data.decode().split("\0")
        key = (f"{service}+{arg}" if arg else service, src, dst)
        if key in self.answers:
            return f"result={self.answers[key]}\n".encode()
        domains = dict(policy_view_domains(self.app))
        for n in (src, dst):
            if n not in domains and not n.startswith("@"):
                domains[n] = {"tags": [], "type": "AppVM", "template_for_dispvms": False,
                              "default_dispvm": None, "icon": "", "internal": False,
                              "power_state": "Halted",
                              "uuid": str(uuid.uuid5(uuid.NAMESPACE_DNS, n))}
        domains.setdefault("dom0", {"tags": [], "type": "AdminVM", "icon": "",
                                    "template_for_dispvms": False, "default_dispvm": None,
                                    "internal": False, "power_state": "Running",
                                    "uuid": "00000000-0000-0000-0000-000000000000"})
        try:
            req = Request(service, f"+{arg}", src, dst, system_info={"domains": domains})
            rule = self.policy.find_matching_rule(req)
        except (AccessDenied, RequestError):
            return b"result=deny\n"
        act = type(rule.action).__name__.lower()
        # The real EvalSimple answers an ask whose target is @default with deny:
        # it has no target to evaluate, and no one to ask.
        if act == "ask" and dst == "@default":
            return b"result=deny\n"
        return b"result=allow\n" if act in ("allow", "ask") else b"result=deny\n"


def policy_view_domains(app) -> dict:
    """qubesd's system information for the fake fleet."""
    domains = {}
    for vm in app.domains.values():
        props = vm.__dict__["_props"]
        dd = props.get("default_dispvm")
        domains[vm.name] = {"tags": sorted(vm.tags.raw()), "type": vm.klass,
                            "template_for_dispvms": bool(props.get("template_for_dispvms")),
                            "default_dispvm": None if dd is None else dd.name, "icon": "",
                            "internal": False, "power_state": vm.__dict__["_power"],
                            "uuid": str(uuid.uuid5(uuid.NAMESPACE_DNS, vm.name))}
    return domains


def offline(argv, data=b""):
    """A qrexec client that never answers: every policy item is an error."""
    from qmcp.policyread import PolicyReadError
    raise PolicyReadError(f"{argv[-1]}: offline")
