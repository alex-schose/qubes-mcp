# Upstream Qubes OS 4.3 qrexec policy (test baseline)

`tests/test_policy_v2.py` loads these files next to `policy/30-qmcp.policy`
so the offline matrix runs against Qubes' real default policy rather than a
hand-written subset. They are test data only: the installer never ships them.

Fetched on 2026-10-01 from the `release4.3` branches:

| File | Source |
|---|---|
| `90-default.policy`, `85-admin-backup-restore.policy`, `91-admin-default-deny.policy`, `include/admin-{global,local}-{ro,rwx}` | `QubesOS/qubes-core-admin`, `qubes-rpc-policy/` |
| `90-default-gui-daemon.policy` | `QubesOS/qubes-gui-daemon`, `common/` (added 2026-12-19: it decides `qubes.ClipboardPaste` between qubes, ask) |
| `90-admin-policy-default.policy`, `include/admin-policy-{ro,rwx}` | `QubesOS/qubes-core-qrexec`, `policy.d/` |
| `90-admin-default.policy` | generated: upstream builds it at package time with `qubes-rpc-policy/generate-admin-policy`, which prepends `90-admin-default.policy.header` and adds one `!include-service` line per method registered in `qubes/api/admin.py`. It was rebuilt here from the release4.3 `admin.py`, with device classes pci, block, usb, mic and VM classes AdminVM, AppVM, DispVM, RemoteVM, StandaloneVM, TemplateVM. |

These files are part of Qubes OS and keep its licence (LGPL-2.1-or-later). They
are a record of upstream's defaults on that date, not of any particular dom0.
On a real install, other packages add files of their own: `qmcp check`, from
qmcp-mgmt, compares the installed file with the release's and asks qrexec its
36 questions against the policy as installed. `tests/test_policy_v2.py` runs
offline against the copy here. Its `QMCP_POLICY_BASELINE` is for a disposable
test machine's dom0, never a production one.
