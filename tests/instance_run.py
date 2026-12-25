"""Run the unit suite as a second qmcp instance.

    python3 tests/instance_run.py [NAME] [unittest args...]

The suite is written in the default instance's names. This copies `tests/`
and `policy/` to a temporary tree, rewrites every default-instance name in
the copy to instance NAME's (`ai-managed` -> `NAME-managed`, `qmcp-lead-p01`
-> `NAME-lead-p01`, AI qube names `ai-...` -> `NAME-...`, `qmcp-mgmt` ->
`qmcp-mgmt-NAME`, the installed file's name `30-qmcp` -> `30-qmcp-NAME`; the
shipped `30-qmcp.policy` keeps its name), renders
instance NAME's policy file with `policy/instance.py` beside the default one,
and runs the suite there with `QMCP_INSTANCE=NAME` (and the hub's server
with `QUBES_MCP_MGMT=qmcp-mgmt-NAME`) against this tree's library. A test that passes as the default instance and fails here is either a
default name the library still takes from somewhere but `qmcp.names`, or a
name this rewrite misses; both are worth reading.

Names every instance shares stay as they are: the `qmcp.*` services, the
markers `mcp-mgmt`, `mcp-held` and `mcp-ai`, and
1.x's fixed-name leftovers (`ai-exec ai-net ai-full qmcp-stopped
qmcp-hubblind qmcp-anon qmcp-open qmcp-open-fw`). The hub's name is read
from a file the tests write, and becomes `mcp-control-NAME` with it.
"""
from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHARED = ("ai-exec", "ai-net", "ai-full", "qmcp-stopped", "qmcp-hubblind", "qmcp-anon",
          "qmcp-open-fw", "qmcp-open")
#: The words after `qmcp-` that are this instance's badges or features.
WORDS = (r"(?:lead|proj|dump|model|blocked|guarded|quarantine|birth|adopt|use|proxy"
         r"|owner|id|leaving|tombstone|egress-locked)")
_SHARED_RE = re.compile(r"(?<![A-Za-z_.-])(" + "|".join(map(re.escape, SHARED)) + r")(?![\w-])")
_BADGE_RE = re.compile(r"(?<![A-Za-z_.-])qmcp-(" + WORDS + r")(?=[^\w]|-p[0-9]|_|$)")
_MGMT_RE = re.compile(r"(?<![A-Za-z_.-])qmcp-mgmt(-tpl)?(?![\w-])")
#: The policy file as policy.Get names it; the shipped file keeps its name.
_POLICY_RE = re.compile(r"(?<![A-Za-z_.-])30-qmcp(?=[^\w.-]|$)")
_HUB_RE = re.compile(r"(?<![A-Za-z_.-])mcp-control(?![\w.-])")
_AI_RE = re.compile(r"(?<![A-Za-z_.-])ai-(?=[A-Za-z0-9\"'{])")
#: A default dump sink's name (`osint-dump`, `hub-dump`): instance N's carry
#: `-N` (`names.sink_name`). Not the drop-box tag `ai-dump`, nor a badge.
_SINK_RE = re.compile(r"(?<![A-Za-z_.-])(?!ai-|qmcp-|project-)([a-z][a-z0-9]*)-dump(?![\w-])")


def rewrite(text: str, n: str) -> str:
    keep = {}

    def hold(m):
        key = f"\0{len(keep)}\0"
        keep[key] = m.group(0)
        return key
    text = _SHARED_RE.sub(hold, text)
    text = _MGMT_RE.sub(lambda m: f"qmcp-mgmt{m.group(1) or ''}-{n}", text)
    text = _POLICY_RE.sub(f"30-qmcp-{n}", text)
    text = _BADGE_RE.sub(lambda m: f"{n}-{m.group(1)}", text)
    text = _HUB_RE.sub(f"mcp-control-{n}", text)
    text = _SINK_RE.sub(lambda m: f"{m.group(1)}-dump-{n}", text)
    text = _AI_RE.sub(f"{n}-", text)
    for key, value in keep.items():
        text = text.replace(key, value)
    return text


#: Suites the translation does not run. test_gui opens windows. The policy
#: suite reads the shipped policy text by its own name: what N's file says is
#: proven by tests/test_policy_v2.py's TwoInstances (the default file and N's
#: rendered beside it, on qrexec's parser) and tests/test_instances.py, both
#: in the default run. test_doc_facts holds the shipped docs, which name the
#: default instance, to the code; the docs are not translated.
NOT_TRANSLATED = ("test_gui.py", "test_policy_v2.py", "test_doc_facts.py")


def main(argv) -> int:
    n = argv[1] if len(argv) > 1 and not argv[1].startswith("-") else "lab"
    rest = argv[2:] if len(argv) > 1 and not argv[1].startswith("-") else argv[1:]
    sys.path.insert(0, str(ROOT / "policy"))
    import instance
    instance.check_name(n)
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=f"qmcp-instance-{n}-"))
    try:
        shutil.copytree(ROOT / "tests", tmp / "tests",
                        ignore=shutil.ignore_patterns("__pycache__"))
        for f in (tmp / "tests").rglob("*.py"):
            if f.name in ("instance_run.py", "test_instances.py"):
                continue
            f.write_text(rewrite(f.read_text(), n))
        shutil.copytree(ROOT / "policy", tmp / "policy",
                        ignore=shutil.ignore_patterns("__pycache__"))
        default = (ROOT / "policy" / "30-qmcp.policy").read_text()
        (tmp / "policy" / f"30-qmcp-{n}.policy").write_text(instance.render(default, n))
        for d in ("dom0", "qubes_mcp", "deploy"):
            if (ROOT / d).exists():
                os.symlink(ROOT / d, tmp / d)
        for f in ("pyproject.toml",):
            shutil.copy(ROOT / f, tmp / f)
        # The hub's server is told its qmcp-mgmt as instance N's hub and leads
        # are started with it.
        env = dict(os.environ, QMCP_INSTANCE=n, QUBES_MCP_MGMT=f"qmcp-mgmt-{n}")
        mods = rest or sorted(f"tests.{p.stem}" for p in (tmp / "tests").glob("test_*.py")
                              if p.name not in NOT_TRANSLATED)
        return subprocess.call([sys.executable, "-W", "error::DeprecationWarning",
                                "-m", "unittest", *mods], cwd=tmp, env=env)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
