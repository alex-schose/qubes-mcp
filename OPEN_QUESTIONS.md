# Open questions — qubes-mcp

Design questions I want review on, from people who know the Qubes Admin API and
qrexec policy (R4.2+). Questions about removed mechanisms are in the git history.

Discuss in the **[qubes-devel thread](https://groups.google.com/g/qubes-devel/c/4NuSqL64DVE)** (it reviewed an earlier design),
the **[Qubes forum thread](https://forum.qubes-os.org/t/41387)**, or a GitHub
issue.

---

1. **No prefix wildcard for services.** To refuse the Admin API to a group of
   qubes regardless of include files, the rulebook lists every method qubesd 4.3
   registers (122, device classes expanded), the two volume Import services and
   the policy API, each with an `@anyvm` target, and adds `* * @tag:ai-managed
   @adminvm deny` behind an allowlist of the services a qube needs to boot and
   report itself, its clock and its desktop notifications.
   A method added by a later extension is covered only by Qubes' empty default
   includes. Would a service-prefix match (`admin.*`) be acceptable upstream, or
   is there a better shape?

2. **`VMCollection` cache lag after `admin.vm.CreateDisposable`.**
   `app.domains[name]` raises `KeyError` for seconds after the call returns the
   new disposable's name, so qmcp stamps and checks the disposable through
   direct `qubesd_call`s. Is the lazy collection the intended client contract,
   or a missing invalidation hook?

3. **What `admin.vm.CreateDisposable` copies.** It gives the new disposable its
   template's tags (all but `created-by-*`), so after every disposable qmcp
   removes each of its badges the new qube must not carry, reads the tags back,
   and rolls the qube back on any mismatch. (qmcp no longer uses `clone_vm` for
   copies: it creates the qube empty and copies what it chooses.) Is there a
   documented list of what `CreateDisposable` copies, or a way to create one
   without copying tags, so this does not depend on observing the platform?
